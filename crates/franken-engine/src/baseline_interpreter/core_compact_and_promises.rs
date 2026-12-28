use super::*;

/// One immediately consumed selection. Each id before the owner contributes
/// a shape label and a work charge inside a callback. Keep short explicit
/// chains on the stack and leave longer or implicit ones to [[Get]].
pub(super) struct InheritedDataRead {
    pub(super) prefix: [ObjectId; 8],
    pub(super) depth: usize,
    pub(super) owner: ObjectId,
    pub(super) value: Value,
    pub(super) label: Label,
}

#[cfg(test)]
mod split_resource_tests {
    use super::*;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser_api_stability::parse_script;

    fn module(source: &str) -> Ir3Module {
        let tree = parse_script(source).expect("split regression parses");
        lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "string-split-resources.js"),
            &LoweringContext::new("string-split", "bounded-literal-split", "native"),
        )
        .expect("split regression lowers")
        .ir3
    }

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.granted_capabilities.extend(RuntimeCapability::ALL);
        InterpreterCore::new(config, "string-split-resources")
    }

    fn operands(
        core: &mut InterpreterCore,
        subject: &JsString,
        separator: &JsString,
        limit: usize,
    ) {
        core.set_reg(0, Value::Str(separator.clone()));
        core.set_reg(1, Value::Int(limit as i64));
        // Keep the subject in the runtime's memory estimate during direct
        // builtin calls, just as the receiver register does during execution.
        core.set_reg(2, Value::Str(subject.clone()));
    }

    fn split(
        core: &mut InterpreterCore,
        module: &Ir3Module,
        subject: &JsString,
    ) -> Result<Value, InterpreterError> {
        core.string_split_impl(module, subject, RegRange { start: 0, count: 2 })
    }

    fn pieces(core: &InterpreterCore, value: Value) -> Vec<JsString> {
        let Value::Object(array) = value else {
            panic!("split must return an array");
        };
        let properties = &core.heap[array.0 as usize].properties;
        let Value::Int(length) = properties.get("length").expect("array length") else {
            panic!("split length must be an integer");
        };
        (0..*length)
            .map(|index| {
                let Value::Str(piece) = properties.get(&index.to_string()).expect("split piece")
                else {
                    panic!("split elements must be strings");
                };
                piece.clone()
            })
            .collect()
    }

    #[test]
    fn literal_split_honors_limit_without_visiting_an_unjoined_suffix() {
        let module = module("0");
        let leaf = JsString::from("z".repeat(2048));
        let mut suffix = leaf.clone();
        for _ in 0..128 {
            suffix = suffix.concat(&leaf);
        }
        let subject = JsString::from("first,").concat(&suffix);
        assert!(suffix.unjoined_concat_children().is_some());
        assert!(subject.unjoined_concat_children().is_some());

        for (separator, expected) in [(",", "first"), ("", "f")] {
            let mut core = core();
            operands(&mut core, &subject, &JsString::from(separator), 1);
            core.json_reserve_temporary(17).unwrap();
            core.config.instruction_budget = core.instructions_executed + 64;
            let result = split(&mut core, &module, &subject).unwrap();
            assert_eq!(pieces(&core, result), vec![JsString::from(expected)]);
            assert_eq!(core.json_parse_temporary_bytes, 17);
            assert!(subject.unjoined_concat_children().is_some());
            assert!(suffix.unjoined_concat_children().is_some());
            core.json_release_temporary(17);
        }

        // A longer needle cannot match: admit only the one-element result,
        // even when preparing its KMP table would exceed the work allowance.
        let mut core = core();
        let short = JsString::from("x");
        operands(&mut core, &short, &subject, 1);
        core.config.instruction_budget = core.instructions_executed + 8;
        let result = split(&mut core, &module, &short).unwrap();
        assert_eq!(pieces(&core, result), vec![short]);
        assert!(subject.unjoined_concat_children().is_some());
    }

    #[test]
    fn literal_split_charges_scan_work_and_cancellation_and_releases_scratch() {
        let module = module("0");
        let subject = JsString::from("x".repeat(32768));
        for cancelled in [false, true] {
            let mut core = core();
            operands(&mut core, &subject, &JsString::from(","), 1);
            core.json_reserve_temporary(17).unwrap();
            let budget = core.config.instruction_budget;
            if cancelled {
                let token = CancellationToken::new();
                token.cancel();
                core.config.cancellation_token = Some(token);
            } else {
                core.config.instruction_budget = core.instructions_executed + 128;
            }
            let outcome = split(&mut core, &module, &subject);
            if cancelled {
                assert!(matches!(outcome, Err(InterpreterError::Cancelled)));
            } else {
                assert!(matches!(
                    outcome,
                    Err(InterpreterError::BudgetExhausted { .. })
                ));
            }
            assert_eq!(core.json_parse_temporary_bytes, 17);

            core.config.instruction_budget = budget;
            core.config.cancellation_token = None;
            let short = JsString::from("a,b");
            operands(&mut core, &short, &JsString::from(","), 1);
            let result = split(&mut core, &module, &short).unwrap();
            assert_eq!(pieces(&core, result), vec![JsString::from("a")]);
            assert_eq!(core.json_parse_temporary_bytes, 17);
            core.json_release_temporary(17);
        }
    }

    #[test]
    fn literal_split_admits_needle_output_and_rope_frontier_before_growth() {
        let module = module("0");
        for mode in 0..3 {
            let mut core = core();
            core.alloc_array_with_prototype(None).unwrap();
            let leaf = JsString::from("x".repeat(2048));
            let subject = if mode == 2 {
                let mut rope = leaf.clone();
                for _ in 0..512 {
                    rope = rope.concat(&leaf);
                }
                rope
            } else {
                JsString::from("x".repeat(32768))
            };
            let separator = match mode {
                0 => JsString::from(format!("{}y", "x".repeat(8192))),
                1 => JsString::from(","),
                _ => JsString::empty(),
            };
            operands(&mut core, &subject, &separator, 1);
            core.json_reserve_temporary(17).unwrap();
            let memory_budget = core.config.max_total_memory_bytes;
            core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 8192;
            let started = core.instructions_executed;
            let outcome = split(&mut core, &module, &subject);
            assert!(
                matches!(outcome, Err(InterpreterError::MemoryBudgetExceeded { .. })),
                "mode {mode}: {outcome:?}"
            );
            assert!(
                core.instructions_executed - started < 16384,
                "mode {mode} must refuse before scanning the full subject"
            );
            assert_eq!(core.json_parse_temporary_bytes, 17);

            core.config.max_total_memory_bytes = memory_budget;
            let short = JsString::from("ok,tail");
            operands(&mut core, &short, &JsString::from(","), 1);
            let result = split(&mut core, &module, &short).unwrap();
            assert_eq!(pieces(&core, result), vec![JsString::from("ok")]);
            assert_eq!(core.json_parse_temporary_bytes, 17);
            core.json_release_temporary(17);
        }
    }

    #[test]
    fn literal_split_preserves_empty_trailing_overlapping_and_exact_utf16_pieces() {
        let module = module("0");
        let mut core = core();
        for (subject, separator, limit, expected) in [
            ("a,,b,", ",", 10, vec!["a", "", "b", ""]),
            (",a,", ",", 2, vec!["", "a"]),
            ("", "", 10, vec![]),
            ("", ",", 10, vec![""]),
            ("abc", "", 2, vec!["a", "b"]),
            ("aaa", "aa", 10, vec!["", "a"]),
            ("aaab", "aab", 10, vec!["a", ""]),
            ("ababaxababac", "ababac", 10, vec!["ababax", ""]),
            ("ababab", "abab", 10, vec!["", "ab"]),
            ("xab", "abc", 10, vec!["xab"]),
        ] {
            let subject = JsString::from(subject);
            operands(&mut core, &subject, &JsString::from(separator), limit);
            let result = split(&mut core, &module, &subject).unwrap();
            assert_eq!(
                pieces(&core, result),
                expected.into_iter().map(JsString::from).collect::<Vec<_>>()
            );
            assert_eq!(core.json_parse_temporary_bytes, 0);
        }

        for (units, separator, limit, expected) in [
            (
                vec![0x61, 0xd83d, 0xde00, 0x62, 0xd800, 0x63],
                vec![],
                4,
                vec![vec![0x61], vec![0xd83d], vec![0xde00], vec![0x62]],
            ),
            (
                vec![0x61, 0xd83d, 0xde00, 0x62],
                vec![0xd83d],
                10,
                vec![vec![0x61], vec![0xde00, 0x62]],
            ),
            (
                vec![0x61, 0xd83d, 0xde00, 0x62],
                vec![0xde00],
                10,
                vec![vec![0x61, 0xd83d], vec![0x62]],
            ),
            (
                vec![0xd83d, 0xde00, 0xd83d, 0xde00],
                vec![0xd83d, 0xde00],
                3,
                vec![vec![], vec![], vec![]],
            ),
        ] {
            let subject = JsString::from_code_units(&units);
            let separator = JsString::from_code_units(&separator);
            operands(&mut core, &subject, &separator, limit);
            let result = split(&mut core, &module, &subject).unwrap();
            assert_eq!(
                pieces(&core, result),
                expected
                    .iter()
                    .map(|units| JsString::from_code_units(units))
                    .collect::<Vec<_>>()
            );
        }

        // Exercise the legacy capability bridge, which previously split
        // empty separators by Unicode scalars and projected lone surrogates.
        core.set_reg(
            0,
            Value::Str(JsString::from_code_units(&[0xd83d, 0xde00, 0xd800])),
        );
        core.set_reg(1, Value::str(""));
        core.set_reg(2, Value::Int(2));
        let result = core
            .call_builtin(
                "builtin:StringPrototypeSplit",
                RegRange { start: 0, count: 3 },
            )
            .unwrap();
        assert_eq!(
            pieces(&core, result),
            vec![
                JsString::from_code_units(&[0xd83d]),
                JsString::from_code_units(&[0xde00]),
            ]
        );
    }

    #[test]
    fn literal_split_keeps_protocol_and_conversion_order_at_zero_limit() {
        let source = r#"
            const log = [];
            const receiver = { toString() { log.push("receiver"); return "a,b"; } };
            const separator = {
                get [Symbol.split]() { log.push("hook"); return undefined; },
                toString() { log.push("separator"); return ","; }
            };
            const limit = { valueOf() { log.push("limit"); return 0; } };
            const result = String.prototype.split.call(receiver, separator, limit);
            const observations = [log.join(","), String(result.length)];
            const marker = {};
            log.length = 0;
            separator.toString = function() { log.push("separator"); throw marker; };
            let caught = false;
            try { String.prototype.split.call(receiver, separator, limit); }
            catch (error) { caught = error === marker; }
            observations.push(String(caught), log.join(","));
            log.length = 0;
            limit.valueOf = function() { log.push("limit"); throw marker; };
            caught = false;
            try { String.prototype.split.call(receiver, separator, limit); }
            catch (error) { caught = error === marker; }
            observations.push(String(caught), log.join(","));
            observations.join("|");
        "#;
        let mut core = core();
        let result = core.execute(&module(source)).unwrap();
        assert_eq!(
            result.value,
            Value::str(
                "hook,receiver,limit,separator|0|true|hook,receiver,limit,separator|true|hook,receiver,limit"
            )
        );
        assert_eq!(core.json_parse_temporary_bytes, 0);
    }
}

/// Exact, sequential UTF-16 traversal with an admitted rope frontier.
/// Decoding each flat leaf by byte offset avoids both whole-rope joins and
/// the sparse-index initialization that repeated indexed reads can trigger.
struct StringSplitUnits {
    current: Option<JsString>,
    offset: usize,
    second: Option<u16>,
    pending: Vec<JsString>,
    charged: u64,
}

impl StringSplitUnits {
    fn new(value: &JsString) -> Self {
        Self {
            current: Some(value.clone()),
            offset: 0,
            second: None,
            pending: Vec::new(),
            charged: 0,
        }
    }

    fn next(&mut self, core: &mut InterpreterCore) -> Result<Option<u16>, InterpreterError> {
        loop {
            core.json_charge_work()?;
            if let Some(unit) = self.second.take() {
                return Ok(Some(unit));
            }
            let Some(current) = self.current.as_ref() else {
                return Ok(None);
            };
            if let Some([left, right]) = current.unjoined_concat_children() {
                let required = self.pending.len().checked_add(1).ok_or_else(|| {
                    core.memory_budget_error(u64::MAX, core.heap_object_count_u32())
                })?;
                StringOutputBuffer::grow_vec(
                    core,
                    &mut self.pending,
                    required,
                    usize::MAX,
                    &mut self.charged,
                )?;
                self.pending.push(right);
                self.current = Some(left);
                self.offset = 0;
                continue;
            }
            let unit = if current.is_well_formed() {
                let text = current.as_str().expect("well-formed split leaf");
                match text[self.offset..].chars().next() {
                    Some(scalar) => {
                        self.offset += scalar.len_utf8();
                        let mut units = [0; 2];
                        let encoded = scalar.encode_utf16(&mut units);
                        self.second = encoded.get(1).copied();
                        Some(encoded[0])
                    }
                    None => None,
                }
            } else {
                // An ill-formed leaf already owns exact units, so this read
                // neither scans a UTF-8 prefix nor constructs an index.
                let unit = current.code_unit_at(self.offset);
                self.offset += usize::from(unit.is_some());
                unit
            };
            if unit.is_some() {
                return Ok(unit);
            }
            self.current = self.pending.pop();
            self.offset = 0;
        }
    }

    fn release(self, core: &mut InterpreterCore) {
        let charged = self.charged;
        drop(self);
        core.json_release_temporary(charged);
    }
}

enum RequireResolveSearchPaths {
    Default,
    Directories(Vec<String>),
    Relative(Value),
}

/// A copied Number operand, retaining exact integer bits until the operator
/// selects its conversion (integer equality and ToInt32 need those bits).
#[derive(Clone, Copy)]
enum CompactNumber {
    Int(i64),
    Float(f64),
}

/// Borrow the effective label until the operator commits. Only a Public
/// pair outside a callback or method context counts as a specialization.
pub(super) struct CompactNumberOperands<'a> {
    left: CompactNumber,
    right: CompactNumber,
    slot: StaticWriteSlot,
    pub(super) contextual_label: Option<&'a Label>,
}

impl CompactNumber {
    /// Ordering uses the interpreter's f64 projection even above 2^53.
    /// Equality of two integer slots retains their exact integer bits.
    #[inline]
    fn compare(self, rhs: Self, opcode: CompactTier1Opcode) -> Option<bool> {
        use CompactTier1Opcode as Op;

        Some(match opcode {
            Op::Lt => self.as_f64() < rhs.as_f64(),
            Op::Lte => self.as_f64() <= rhs.as_f64(),
            Op::Gt => self.as_f64() > rhs.as_f64(),
            Op::Gte => self.as_f64() >= rhs.as_f64(),
            Op::Eq | Op::StrictEq | Op::NotEq | Op::StrictNotEq => {
                let equal = match (self, rhs) {
                    (Self::Int(a), Self::Int(b)) => a == b,
                    _ => self.as_f64() == rhs.as_f64(),
                };
                equal ^ matches!(opcode, Op::NotEq | Op::StrictNotEq)
            }
            _ => return None,
        })
    }

    fn from_value(value: &Value) -> Option<Self> {
        match value {
            Value::Int(value) => Some(Self::Int(*value)),
            Value::Float(value) => Some(Self::Float(value.inner())),
            _ => None,
        }
    }

    fn as_f64(self) -> f64 {
        match self {
            Self::Int(value) => value as f64,
            Self::Float(value) => value,
        }
    }

    fn to_int32(self) -> i32 {
        match self {
            Self::Int(value) => value as i32,
            Self::Float(value) => InterpreterCore::js_to_int32(value),
        }
    }
}

impl CompactTier1Opcode {
    #[inline]
    pub(super) fn is_number_prefix_step(self) -> bool {
        use CompactTier1Opcode as Op;
        matches!(
            self,
            Op::LoadInt
                | Op::LoadFloat
                | Op::Move
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::Inc
                | Op::Dec
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr
        )
    }
}

impl InterpreterCore {
    /// False returns the same IP to the ordinary handler without charging
    /// the instruction. A successful guard can be followed by cancellation
    /// at the checkpoint before any guest effect becomes visible.
    #[inline]
    pub(super) fn try_execute_compact_tier1_instruction(
        &mut self,
        flow: &core_streams_and_ifc::DispatchControlFlow<'_>,
        instruction: CompactTier1Instruction,
        checkpoint_guard: &mut Option<crate::checkpoint::CheckpointGuard>,
    ) -> Result<bool, InterpreterError> {
        use CompactTier1Opcode as Op;

        let module = flow.module();
        let dst = u32::from(instruction.dst);
        let lhs = u32::from(instruction.lhs);
        let rhs = u32::from(instruction.rhs);
        // Keep the receiver load in the same compact block as this.field.
        // A derived constructor (including its lexical arrows) needs Tier R's
        // initialization check and catchable ReferenceError before super().
        if instruction.opcode == Op::LoadThis
            && (self.call_stack.top_derived_this_binding().is_some()
                || self
                    .call_stack
                    .last()
                    .is_some_and(|frame| frame.derived_constructor))
        {
            return Ok(false);
        }
        if matches!(instruction.opcode, Op::GetProperty | Op::GetPropertyStatic) {
            let Some((object_id, value)) =
                self.compact_own_data_property_read(&instruction, module)
            else {
                let Some(value) = self.compact_string_data_property(&instruction, module) else {
                    return Ok(false);
                };
                // There is no heap owner (or property-resolution witness)
                // for a string's own units, length or virtual methods. The
                // usual commit still joins seeds, context and live operands.
                self.charge_compact_step(checkpoint_guard)?;
                self.clear_pending_hostcall_result_label();
                self.legacy_regexp_read_label = None;
                let label = if instruction.opcode == Op::GetPropertyStatic {
                    self.unary_operation_label(lhs)?
                } else {
                    self.binary_operation_label(lhs, rhs)?
                };
                self.commit_property_read(dst, value, label, |_| None)?;
                self.record_tier_i_specialization();
                return Ok(true);
            };
            // Only instruction accounting and the cancellation check
            // separate this read from publication. Neither can mutate the
            // receiver, operands or labels. Read the key before a possible
            // aliasing destination write.
            self.charge_compact_step(checkpoint_guard)?;
            if instruction.opcode == Op::GetPropertyStatic {
                let name = &module.constant_pool[instruction.payload as usize];
                if let Some(text) = name.as_str() {
                    self.capture_own_property_resolution_found_str(text, object_id);
                } else {
                    let key = RuntimePropertyKey::String(name.clone());
                    self.capture_property_resolution_found(&key, object_id, 0);
                }
            } else {
                match &self.registers[self.register_base + rhs as usize] {
                    Value::Str(key) => {
                        let key = RuntimePropertyKey::String(key.clone());
                        self.capture_property_resolution_found(&key, object_id, 0);
                    }
                    key => {
                        let index = Self::compact_numeric_array_index(key)
                            .expect("compact numeric key was checked before dispatch");
                        self.capture_index_property_resolution_found(index, object_id, 0);
                    }
                }
            }
            self.write_static_slot(StaticWriteSlot(self.register_base + dst as usize), value);
            self.record_tier_i_specialization();
            self.ip += 1;
            return Ok(true);
        }
        if self.compact_needs_observable_coercion(&instruction) {
            return Ok(false);
        }
        self.charge_compact_step(checkpoint_guard)?;
        match instruction.opcode {
            Op::Baseline => unreachable!("baseline cells never enter compact dispatch"),
            Op::LoadInt | Op::LoadFloat | Op::LoadBool | Op::LoadNull | Op::LoadUndefined => {
                self.write_reg(dst, instruction.scalar_literal())?;
                self.ip += 1;
            }
            Op::LoadThis => {
                let (receiver, label) = self.current_this_binding()?;
                self.write_reg_with_label(dst, receiver, label)?;
                self.ip += 1;
            }
            Op::LoadStr => {
                let pool_index = instruction.payload as u32;
                let value = module.constant_pool.get(pool_index as usize).ok_or(
                    InterpreterError::StringPoolOutOfBounds {
                        index: pool_index,
                        pool_size: module.constant_pool.len() as u32,
                    },
                )?;
                self.write_reg(dst, Value::Str(value.clone()))?;
                self.ip += 1;
            }
            Op::Move => {
                if !self.static_move(dst, lhs) {
                    let result_label = self.unary_operation_label(lhs)?;
                    let value = self.read_reg(lhs)?;
                    self.write_reg_with_label(dst, value, result_label)?;
                }
                self.ip += 1;
            }
            Op::GetProperty | Op::GetPropertyStatic => {
                unreachable!("property reads are checked and committed before scalar operations")
            }
            opcode @ (Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod) => {
                if !self.try_write_compact_number_result(dst, lhs, rhs, |left, right| {
                    Self::compact_number_result(left, right, opcode)
                }) {
                    if opcode == Op::Add {
                        let _bigint_peak = self.preflight_bigint_add(dst, lhs, rhs)?;
                    }
                    let result_label = self.binary_operation_label(lhs, rhs)?;
                    let result = match opcode {
                        Op::Add => self.eval_add(Some(module), lhs, rhs)?,
                        Op::Sub => self.eval_arith(lhs, rhs, "sub")?,
                        Op::Mul => self.eval_arith(lhs, rhs, "mul")?,
                        Op::Div => self.eval_div(lhs, rhs)?,
                        Op::Mod => self.eval_mod(lhs, rhs)?,
                        _ => unreachable!("compact Number arithmetic opcode"),
                    };
                    self.write_reg_with_label(dst, result, result_label)?;
                }
                self.ip += 1;
            }
            Op::Exp => {
                let result_label = self.binary_operation_label(lhs, rhs)?;
                let result = self.eval_exp(lhs, rhs)?;
                self.write_reg_with_label(dst, result, result_label)?;
                self.ip += 1;
            }
            Op::UnaryNeg => {
                let result_label = self.unary_operation_label(lhs)?;
                let result = self.eval_unary_neg(lhs)?;
                self.write_reg_with_label(dst, result, result_label)?;
                self.ip += 1;
            }
            // `++`/`--` (bd-9vouw.119): a safe integer steps in place,
            // as `x -= -1` did through the Sub fast path; anything else
            // (a BigInt, a float, a string) steps through `eval_step`.
            Op::Inc | Op::Dec => {
                let delta: i64 = if instruction.opcode == Op::Inc { 1 } else { -1 };
                if !self.try_write_compact_number_result(dst, lhs, lhs, |left, right| {
                    Self::compact_number_result(left, right, instruction.opcode)
                }) {
                    let result_label = self.unary_operation_label(lhs)?;
                    let result = self.eval_step(lhs, delta)?;
                    self.write_reg_with_label(dst, result, result_label)?;
                }
                self.ip += 1;
            }
            Op::UnaryPlus => {
                let result_label = self.unary_operation_label(lhs)?;
                let result = self.eval_unary_plus(lhs)?;
                self.write_reg_with_label(dst, result, result_label)?;
                self.ip += 1;
            }
            Op::LogicalNot => {
                let result_label = self.unary_operation_label(lhs)?;
                let result = !self.read_reg_ref(lhs)?.is_truthy();
                self.write_reg_with_label(dst, Value::Bool(result), result_label)?;
                self.ip += 1;
            }
            Op::BitNot => {
                let result_label = self.unary_operation_label(lhs)?;
                let result = self.eval_bit_not(lhs)?;
                self.write_reg_with_label(dst, result, result_label)?;
                self.ip += 1;
            }
            Op::TypeOf => {
                let result_label = self.unary_operation_label(lhs)?;
                let value = self.read_reg(lhs)?;
                self.write_reg_with_label(dst, Value::str(value.typeof_name()), result_label)?;
                self.ip += 1;
            }
            Op::Void => {
                let result_label = self.unary_operation_label(lhs)?;
                let _ = self.read_reg(lhs)?;
                self.write_reg_with_label(dst, Value::Undefined, result_label)?;
                self.ip += 1;
            }
            opcode @ (Op::Lt
            | Op::Lte
            | Op::Gt
            | Op::Gte
            | Op::Eq
            | Op::StrictEq
            | Op::NotEq
            | Op::StrictNotEq) => {
                if !self.try_write_compact_number_result(dst, lhs, rhs, |left, right| {
                    left.compare(right, opcode).map(Value::Bool)
                }) {
                    let label = self.binary_operation_label(lhs, rhs)?;
                    let result = match opcode {
                        Op::Lt => self.eval_relational(lhs, rhs, "<")?,
                        Op::Lte => self.eval_relational(lhs, rhs, "<=")?,
                        Op::Gt => self.eval_relational(lhs, rhs, ">")?,
                        Op::Gte => self.eval_relational(lhs, rhs, ">=")?,
                        Op::Eq => self.eval_equality(lhs, rhs, false, false)?,
                        Op::StrictEq => self.eval_equality(lhs, rhs, true, false)?,
                        Op::NotEq => self.eval_equality(lhs, rhs, false, true)?,
                        Op::StrictNotEq => self.eval_equality(lhs, rhs, true, true)?,
                        _ => unreachable!("compact comparison opcode"),
                    };
                    self.write_reg_with_label(dst, result, label)?;
                }
                self.ip += 1;
            }
            opcode @ (Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr) => {
                if !self.try_write_compact_number_result(dst, lhs, rhs, |left, right| {
                    Self::compact_number_result(left, right, opcode)
                }) {
                    let operator = match opcode {
                        Op::BitAnd => "&",
                        Op::BitOr => "|",
                        Op::BitXor => "^",
                        Op::Shl => "<<",
                        Op::Shr => ">>",
                        Op::Ushr => ">>>",
                        _ => unreachable!("compact bitwise opcode"),
                    };
                    let result_label = self.binary_operation_label(lhs, rhs)?;
                    let result = self.eval_bitwise(lhs, rhs, operator)?;
                    self.write_reg_with_label(dst, result, result_label)?;
                }
                self.ip += 1;
            }
            Op::Jump => {
                self.compact_tier1_jump(instruction.payload as u32);
            }
            Op::JumpIf | Op::JumpIfNot | Op::JumpIfNullish => {
                self.push_branch_pc_label_if_tainted(flow, lhs)?;
                let value = self.read_reg_ref(lhs)?;
                let taken = if instruction.opcode == Op::JumpIfNullish {
                    value.is_nullish()
                } else {
                    value.is_truthy() == (instruction.opcode == Op::JumpIf)
                };
                self.finish_compact_branch(instruction, taken);
            }
            Op::Halt => return Err(InterpreterError::Halted),
        }
        Ok(true)
    }

    #[inline(always)]
    pub(super) fn record_tier_i_specialization(&mut self) {
        self.tier_i_specialized_instructions_executed = self
            .tier_i_specialized_instructions_executed
            .saturating_add(1);
    }

    /// Read both Numbers and their labels before any aliased write. All
    /// three built-in labels and the result cost zero temporary bytes, so
    /// the pair check also proves the temporary peak fits. Leave even a
    /// losing Custom label to the fully accounted transaction.
    #[inline(always)]
    pub(super) fn compact_number_operands(
        &self,
        dst: u32,
        lhs: u32,
        rhs: u32,
    ) -> Option<CompactNumberOperands<'_>> {
        if dst >= self.config.max_registers
            || lhs >= self.config.max_registers
            || rhs >= self.config.max_registers
        {
            return None;
        }
        let actual_dst = self.register_base.checked_add(dst as usize)?;
        let actual_lhs = self.register_base.checked_add(lhs as usize)?;
        let actual_rhs = self.register_base.checked_add(rhs as usize)?;
        let left = CompactNumber::from_value(self.registers.get(actual_lhs)?)?;
        let right = CompactNumber::from_value(self.registers.get(actual_rhs)?)?;
        let operands = if self.all_register_labels_public {
            if actual_lhs.max(actual_rhs) >= self.register_labels.len() {
                return None;
            }
            &Label::Public
        } else {
            let a = self.register_labels.get(actual_lhs)?;
            let b = self.register_labels.get(actual_rhs)?;
            if !Self::static_register_label(a) || !Self::static_register_label(b) {
                return None;
            }
            a.max(b)
        };
        let contextual_label = match self.active_execution_context_label() {
            Some(context) if Self::static_register_label(context) => Some(operands.max(context)),
            Some(_) => return None,
            None if matches!(operands, Label::Public) => None,
            None => Some(operands),
        };
        let winner = contextual_label.unwrap_or(&Label::Public);
        if !self.static_register_pair_fits(actual_dst, &Value::Undefined, winner) {
            return None;
        }
        Some(CompactNumberOperands {
            left,
            right,
            slot: StaticWriteSlot(actual_dst),
            contextual_label,
        })
    }

    /// The closure performs only primitive operations and can decline a
    /// result (NaN payload, overflowing step) before any state is changed.
    /// No guest calls or mutations can invalidate the checked write slot.
    #[inline(always)]
    fn try_write_compact_number_result(
        &mut self,
        dst: u32,
        lhs: u32,
        rhs: u32,
        op: impl FnOnce(CompactNumber, CompactNumber) -> Option<Value>,
    ) -> bool {
        let Some(operands) = self.compact_number_operands(dst, lhs, rhs) else {
            return false;
        };
        let Some(result) = op(operands.left, operands.right) else {
            return false;
        };
        let slot = operands.slot;
        if let Some(label) = operands.contextual_label {
            let label = label.clone();
            self.commit_static_register_pair(slot.0, result, label);
        } else {
            self.write_static_slot(slot, result);
            self.record_tier_i_specialization();
        }
        true
    }

    /// Preserve integer bits until an operator requires conversion to f64.
    #[inline(always)]
    fn compact_number_result(
        left: CompactNumber,
        right: CompactNumber,
        opcode: CompactTier1Opcode,
    ) -> Option<Value> {
        use CompactTier1Opcode as Op;

        match opcode {
            Op::Inc | Op::Dec => {
                let CompactNumber::Int(value) = left else {
                    return None;
                };
                let stepped = value.checked_add(if opcode == Op::Inc { 1 } else { -1 })?;
                return (MIN_SAFE_INTEGER..=MAX_SAFE_INTEGER)
                    .contains(&stepped)
                    .then_some(Value::Int(stepped));
            }
            Op::BitAnd | Op::BitOr | Op::BitXor | Op::Shl | Op::Shr | Op::Ushr => {
                let left = left.to_int32();
                let right = right.to_int32();
                let shift = (right as u32) & 31;
                return Some(Value::Int(match opcode {
                    Op::BitAnd => (left & right) as i64,
                    Op::BitOr => (left | right) as i64,
                    Op::BitXor => (left ^ right) as i64,
                    Op::Shl => left.wrapping_shl(shift) as i64,
                    Op::Shr => left.wrapping_shr(shift) as i64,
                    Op::Ushr => (left as u32).wrapping_shr(shift) as i64,
                    _ => unreachable!("compact bitwise opcode"),
                }));
            }
            Op::Add | Op::Sub | Op::Mul | Op::Div | Op::Mod => {}
            _ => return None,
        }
        let result = if let (CompactNumber::Int(left), CompactNumber::Int(right)) = (left, right) {
            match opcode {
                Op::Add => js_int_add(left, right),
                Op::Sub => js_int_sub(left, right),
                Op::Mul => js_int_mul(left, right),
                Op::Div => js_number_to_value(left as f64 / right as f64),
                Op::Mod => js_int_mod(left, right),
                _ => unreachable!("compact Number arithmetic opcode is statically selected"),
            }
        } else {
            let (left, right) = (left.as_f64(), right.as_f64());
            js_number_to_value(match opcode {
                Op::Add => left + right,
                Op::Sub => left - right,
                Op::Mul => left * right,
                Op::Div => left / right,
                Op::Mod => left % right,
                _ => unreachable!("compact Number arithmetic opcode is statically selected"),
            })
        };
        // Float64 retains NaN payload bits. Let the canonical operator
        // choose that representation, including NaNs produced from otherwise
        // numeric inputs, rather than relying on optimizer propagation here.
        if matches!(&result, Value::Float(value) if value.is_nan()) {
            return None;
        }
        Some(result)
    }

    // Project one step from live slots. No cached operand can outlive a
    // preceding assignment, and the caller commits only zero-byte writes.
    #[inline]
    fn labeled_number_step(
        &self,
        cell: CompactTier1Instruction,
        width: usize,
        context: &Label,
    ) -> Option<(usize, Value)> {
        use CompactTier1Opcode as Op;

        let base = self.register_base;
        let dst = usize::from(cell.dst);
        if dst >= width || !cell.opcode.is_number_prefix_step() {
            return None;
        }
        let dst = base + dst;
        if !Self::static_register_value(self.registers.get(dst)?) {
            return None;
        }
        let destination = self.register_labels.get(dst)?;
        if matches!(cell.opcode, Op::LoadInt | Op::LoadFloat) {
            // A seeded literal can retain a higher destination label.
            // Both seeded and ordinary writes agree at the context.
            return (destination == context).then(|| (dst, cell.scalar_literal()));
        }

        let lhs = usize::from(cell.lhs);
        let rhs = if matches!(cell.opcode, Op::Move | Op::Inc | Op::Dec) {
            lhs
        } else {
            usize::from(cell.rhs)
        };
        if lhs.max(rhs) >= width {
            return None;
        }
        let (lhs, rhs) = (base + lhs, base + rhs);
        let a = self.register_labels.get(lhs)?;
        if !Self::static_register_label(a) {
            return None;
        }
        let source = self.registers.get(lhs)?;
        if cell.opcode == Op::Move {
            if destination != a.max(context) {
                return None;
            }
            // Preserve all bits, including a NaN payload.
            return match source {
                Value::Int(n) => Some((dst, Value::Int(*n))),
                Value::Float(n) => Some((dst, Value::Float(*n))),
                _ => None,
            };
        }
        let b = self.register_labels.get(rhs)?;
        if !Self::static_register_label(b) || destination != a.max(b).max(context) {
            return None;
        }
        let left = CompactNumber::from_value(source)?;
        let right = CompactNumber::from_value(self.registers.get(rhs)?)?;
        Some((dst, Self::compact_number_result(left, right, cell.opcode)?))
    }

    /// Execute Numbers only in the current fallthrough window. The caller
    /// stops that window at the first PC join. No step here can push a label,
    /// invoke guest code, allocate, or change a GC threshold. Recompute the
    /// join on every step, even for an aliased source. A change to a label
    /// belongs to the ordinary handler at the first uncommitted IP.
    pub(super) fn compact_labeled_number_prefix(
        &mut self,
        block: &[CompactTier1Instruction],
        guard: &mut Option<CheckpointGuard>,
    ) -> usize {
        let room = self.compact_prefix_room(block.len(), guard.is_some());
        if room < 2
            || self.all_register_labels_public
            || !self.pending_lazy_seeds.is_empty()
            || self.memory_request_exceeds_budget(
                self.estimated_memory_bytes,
                self.config.max_total_memory_bytes,
            )
        {
            return 0;
        }
        let Some(context) = self.active_execution_context_label() else {
            return 0;
        };
        if matches!(context, Label::Public | Label::Custom { .. }) {
            return 0;
        }
        let context = context.clone();
        let base = self.register_base;
        let width = self
            .registers
            .len()
            .min(self.register_labels.len())
            .saturating_sub(base)
            .min(self.config.max_registers as usize);
        let mut count = 0;
        for cell in &block[..room] {
            let Some((dst, value)) = self.labeled_number_step(*cell, width, &context) else {
                break;
            };
            self.note_register_written(dst);
            self.mutate_registers_by_bytes(0, 0, |registers| registers[dst] = value);
            count += 1;
        }
        // Contextual writes never count as Public specializations.
        self.charge_compact_prefix(count, guard);
        count
    }

    /// `Move dst, src` when the source value and label own no dynamic bytes
    /// and the destination is eligible for a static write: the write
    /// `write_reg_with_label` makes on its static path, without cloning the
    /// label through a budget check (a static label is zero bytes; the
    /// eligibility check refuses an over-budget state, which the generic
    /// path reports) (bd-9vouw.504). False leaves every register untouched.
    #[inline(always)]
    pub(super) fn static_move(&mut self, dst: u32, src: u32) -> bool {
        if dst >= self.config.max_registers || src >= self.config.max_registers {
            return false;
        }
        let actual_src = self.register_base + src as usize;
        let actual_dst = self.register_base + dst as usize;
        let Some(value) = self.registers.get(actual_src) else {
            return false;
        };
        let source = if self.all_register_labels_public && actual_src < self.register_labels.len() {
            &Label::Public
        } else {
            let Some(label) = self.register_labels.get(actual_src) else {
                return false;
            };
            // Even a losing Custom operand needs the temporary clone preflight.
            if !Self::static_register_label(label) {
                return false;
            }
            label
        };
        let winner = self
            .active_execution_context_label()
            .filter(|&context| context > source)
            .unwrap_or(source);
        if !self.static_register_pair_fits(actual_dst, value, winner) {
            return false;
        }
        self.commit_static_register_pair(actual_dst, value.clone(), winner.clone());
        true
    }

    /// Store a compact operator's Public static result in the slot
    /// the compact operand guards found eligible: the write
    /// `write_reg_with_label` makes on its static path, without checking
    /// eligibility a second time (bd-9vouw.504). No guest code or register
    /// mutation may run between the eligibility check and this write.
    #[inline(always)]
    pub(super) fn write_static_slot(&mut self, slot: StaticWriteSlot, value: Value) {
        let StaticWriteSlot(actual_reg) = slot;
        self.commit_static_register_pair(actual_reg, value, Label::Public);
    }

    /// Strict equality often overwrites its own literal temporary, as in
    /// numeric switch arms. Only fold the load when the comparison must
    /// finish before the next checkpoint. The branch keeps its own charge,
    /// sees the committed Boolean and still computes its ordinary PC join.
    pub(super) fn try_compact_literal_branch(
        &mut self,
        flow: &core_streams_and_ifc::DispatchControlFlow<'_>,
        literal: CompactTier1Instruction,
        guard: &mut Option<CheckpointGuard>,
    ) -> Result<bool, InterpreterError> {
        use Ir3Instruction as I;
        let Some(
            [
                I::StrictEq { dst, lhs, rhs },
                next @ (I::JumpIf { .. } | I::JumpIfNot { .. }),
                ..,
            ],
        ) = flow.module().instructions.get(self.ip + 1..)
        else {
            return Ok(false);
        };
        if *rhs != u32::from(literal.dst)
            || dst != rhs
            || lhs == rhs
            || *lhs > u32::from(u16::MAX)
            || self.state_capture_tick.is_some()
            || !self.pending_lazy_seeds.is_empty()
            || self.compact_fallthrough_len(3) != 3
            || self
                .config
                .instruction_budget
                .saturating_sub(self.instructions_executed)
                < 3
            || self.compact_prefix_room(2, guard.is_some()) != 2
            || self.gc_safe_point_due()
        {
            return Ok(false);
        }
        let Some(branch) = CompactTier1Program::compile_instruction(next) else {
            return Ok(false);
        };
        if branch.lhs != literal.dst {
            return Ok(false);
        }
        // The literal contributes only the context. Reusing the live operand
        // on both sides checks its label and Number once in the same frame.
        // A seeded temporary might retain a stronger label through the load.
        let Some(operands) = self.compact_number_operands(*dst, *lhs, *lhs) else {
            return Ok(false);
        };
        let slot = operands.slot.0;
        if self.seeded_register_labels.contains(&slot) {
            return Ok(false);
        }
        let label = operands.contextual_label.cloned();
        let Some(number) = CompactNumber::from_value(&literal.scalar_literal()) else {
            return Ok(false);
        };
        let Some(result) = operands.left.compare(number, CompactTier1Opcode::StrictEq) else {
            return Ok(false);
        };
        self.charge_compact_prefix(2, guard);
        // Account both writes even though the literal cannot be observed
        // before the comparison overwrites the same physical slot.
        self.before_seed_surface_write();
        if let Some(label) = label {
            self.commit_static_register_pair(slot, Value::Bool(result), label);
        } else {
            self.write_static_slot(StaticWriteSlot(slot), Value::Bool(result));
            self.record_tier_i_specialization();
        }
        self.charge_compact_step(guard)?;
        self.push_branch_pc_label_if_tainted(flow, *dst)?;
        self.finish_compact_branch(
            branch,
            result == (branch.opcode == CompactTier1Opcode::JumpIf),
        );
        Ok(true)
    }

    /// The caller has bounded this fallthrough window by the current PC join
    /// and fuel. Publish the Boolean even when the branch is its only reader:
    /// cancellation at the second charge must expose the first write.
    #[inline]
    pub(super) fn try_compact_labeled_branch(
        &mut self,
        flow: &core_streams_and_ifc::DispatchControlFlow<'_>,
        comparison: CompactTier1Instruction,
        branch: CompactTier1Instruction,
        guard: &mut Option<CheckpointGuard>,
    ) -> Result<bool, InterpreterError> {
        use CompactTier1Opcode as Op;

        if !matches!(branch.opcode, Op::JumpIf | Op::JumpIfNot)
            || branch.lhs != comparison.dst
            || !self.pending_lazy_seeds.is_empty()
        {
            return Ok(false);
        }
        let dst = u32::from(comparison.dst);
        let Some(operands) =
            self.compact_number_operands(dst, u32::from(comparison.lhs), u32::from(comparison.rhs))
        else {
            return Ok(false);
        };
        let Some(label) = operands.contextual_label else {
            return Ok(false);
        };
        let Some(result) = operands.left.compare(operands.right, comparison.opcode) else {
            return Ok(false);
        };
        let slot = operands.slot.0;
        let label = label.clone();
        self.charge_compact_step(guard)?;
        self.commit_static_register_pair(slot, Value::Bool(result), label);
        self.ip += 1;
        self.charge_compact_step(guard)?;
        self.push_branch_pc_label_if_tainted(flow, dst)?;
        self.finish_compact_branch(branch, result == (branch.opcode == Op::JumpIf));
        Ok(true)
    }

    /// Simulate one trip in program order. A register reused for both a
    /// private intermediate and the public comparison need only regain its
    /// original label at the backedge. No observer can see a partial trip.
    /// Return the number of scalar Tier I specializations per complete trip.
    fn loop_label_specializations(
        &self,
        ops: &[super::compact_fast_paths::FastOp],
        len: usize,
        context: &Label,
    ) -> Option<u64> {
        use super::compact_fast_paths::FastOpcode as Op;

        let (jump, steps) = ops.split_last()?;
        let original = |reg: u16| {
            let index = usize::from(reg);
            if index >= len {
                return None;
            }
            self.register_labels
                .get(self.register_base + index)
                .filter(|label| Self::static_register_label(label))
        };
        // The scalar branch already ran. A public edge must stay public,
        // and a labeled edge must reproduce its established PC frame.
        if original(jump.lhs)? != context {
            return None;
        }
        let mut writes = [(0u16, &Label::Public); 10];
        let mut used = 0;
        let mut specialized = 1; // The branch itself.
        for op in steps {
            let read = |reg| {
                writes[..used]
                    .iter()
                    .find(|(dst, _)| *dst == reg)
                    .map(|&(_, label)| label)
                    .or_else(|| original(reg))
            };
            let left = read(op.lhs)?;
            let result = match op.opcode {
                Op::Inc | Op::Dec => left,
                Op::Add
                | Op::Sub
                | Op::Mul
                | Op::Div
                | Op::Mod
                | Op::BitAnd
                | Op::BitOr
                | Op::BitXor
                | Op::Shl
                | Op::Shr
                | Op::Ushr
                | Op::Lt
                | Op::Lte
                | Op::Gt
                | Op::Gte => left.max(read(op.rhs)?),
                _ => return None,
            };
            let destination = original(op.dst)?;
            // Retain the uniform-context proof for non-public control.
            if *context != Label::Public && (result > context || destination != context) {
                return None;
            }
            let label = result.max(context);
            specialized += u64::from(*label == Label::Public);
            if let Some(slot) = writes[..used].iter_mut().find(|(reg, _)| *reg == op.dst) {
                slot.1 = label;
            } else {
                *writes.get_mut(used)? = (op.dst, label);
                used += 1;
            }
        }
        for &(reg, label) in &writes[..used] {
            if original(reg)? != label {
                return None;
            }
        }
        Some(specialized)
    }

    /// Called immediately after a taken compact conditional branch. Only
    /// advance across whole trips that preserve the PC and register labels.
    pub(super) fn advance_labeled_loop(
        &mut self,
        program: &CompactTier1Program,
        backedge: usize,
        guard: &mut Option<CheckpointGuard>,
    ) {
        let body = self.ip;
        let Some(ops) = program.fast_ops_slice().get(body..=backedge) else {
            return;
        };
        let width = ops.len();
        if !(3..=11).contains(&width)
            || !self.pending_lazy_seeds.is_empty()
            || !self.mapped_argument_bindings.is_empty()
            || self.active_generated_function_artifact.is_some()
            || self.profiling_data.is_some()
            || self.state_capture_tick.is_some()
            || self.gc_safe_point_due()
            || !self.fast_quantum_gc_params().0
            || self
                .hook
                .as_ref()
                .is_some_and(|hook| hook.instruction_hooks_enabled())
            || self.memory_request_exceeds_budget(
                self.estimated_memory_bytes,
                self.config.max_total_memory_bytes,
            )
        {
            return;
        }
        let context = match self.pc_label_stack.last() {
            None if self.active_execution_context_label().is_none() => &Label::Public,
            Some(frame)
                if frame.call_depth == self.call_stack.len()
                    && frame.reconvergence_ip == backedge + 1
                    && !matches!(&frame.label, Label::Public | Label::Custom { .. })
                    && self.active_execution_context_label() == Some(&frame.label)
                    && self.run_label() >= &frame.label =>
            {
                &frame.label
            }
            _ => return,
        };

        // Leave the threshold trip to the scalar branch and stop strictly
        // before any checkpoint. A cancelled step must not write its result.
        let previous = self.jit_loop_iteration_counts.get(backedge);
        let room = self.compact_prefix_room(4096 * width, guard.is_some()) / width;
        let before_promotion = self
            .jit_hot_threshold
            .wrapping_sub(previous)
            .wrapping_sub(1);
        let limit = (room as u64).min(before_promotion);
        if limit < 8 {
            return;
        }
        let base = self.register_base;
        let len = self.register_width.min(self.config.max_registers as usize);
        let Some(specializations) = self.loop_label_specializations(ops, len, context) else {
            return;
        };
        let Some(window) = self.registers.value.get_mut(base..base.saturating_add(len)) else {
            return;
        };
        let Some(batch) = super::integer_loop::attempt(
            window,
            ops,
            super::integer_loop::Entry { body, header: body },
            limit,
            u64::MAX,
            self.config.checkpoint_density,
            || false,
        ) else {
            return;
        };
        let steps = batch.iterations * width as u64;
        self.charge_compact_steps(steps, guard);
        self.tier_i_specialized_instructions_executed = self
            .tier_i_specialized_instructions_executed
            .saturating_add(batch.iterations * specializations);
        self.last_post_run_epoch = None;
        self.seed_epoch = self.seed_epoch.wrapping_add(steps - batch.iterations);
        self.note_registers_written_to(base + batch.dirty_end);
        self.jit_loop_iteration_counts
            .add_count(backedge, batch.iterations - u64::from(batch.exited));
        if batch.exited {
            // Normal dispatch pops the frame at the join.
            self.ip = backedge + 1;
        }
    }

    #[inline]
    fn finish_compact_branch(&mut self, branch: CompactTier1Instruction, taken: bool) {
        self.record_tier_i_specialization();
        if taken {
            self.compact_tier1_jump(branch.payload as u32);
        } else {
            self.ip += 1;
        }
    }

    #[inline]
    pub(super) fn compact_tier1_jump(&mut self, target: u32) {
        let target_ip = target as usize;
        if target_ip < self.ip && self.jit_record_loop_iteration(self.ip) {
            let iteration_count = self.jit_get_loop_iteration_count(self.ip);
            self.emit_tier_promotion_event(0, iteration_count);
        }
        self.ip = target_ip;
    }

    // -- Arithmetic helpers ------------------------------------------------

    pub(super) fn check_string_limit(&self, len: usize) -> Result<(), InterpreterError> {
        if len > self.config.max_string_size {
            Err(InterpreterError::StringLimitExceeded {
                length: len,
                max: self.config.max_string_size,
            })
        } else {
            Ok(())
        }
    }

    pub(super) fn eval_add(
        &self,
        module: Option<&Ir3Module>,
        lhs: u32,
        rhs: u32,
    ) -> Result<Value, InterpreterError> {
        let a = self.read_reg_ref(lhs)?;
        let b = self.read_reg_ref(rhs)?;
        match (a, b) {
            // Int + Int: stay in integer domain if within safe integer range, else promote to float
            (Value::Int(x), Value::Int(y)) => Ok(js_int_add(*x, *y)),
            (Value::BigInt(x), Value::BigInt(y)) => {
                Ok(Value::BigInt(Arc::from(Self::add_bigint_decimal(x, y))))
            }
            // Float + Float: float arithmetic
            (Value::Float(x), Value::Float(y)) => Ok(js_number_to_value(x.inner() + y.inner())),
            // Int + Float or Float + Int: promote to float
            (Value::Int(x), Value::Float(y)) => Ok(js_number_to_value(*x as f64 + y.inner())),
            (Value::Float(x), Value::Int(y)) => Ok(js_number_to_value(x.inner() + *y as f64)),
            // String concatenation. `JsString::concat` joins exact UTF-16
            // code units, so a trailing high surrogate heals against a
            // leading low surrogate into the supplementary code point
            // (bd-neika); well-formed operands keep the UTF-8 fast path.
            (Value::Str(x), Value::Str(y)) => {
                self.check_string_limit(x.len().saturating_add(y.len()))?;
                Ok(Value::Str(x.concat(y)))
            }
            (Value::Str(_), Value::Symbol(_)) | (Value::Symbol(_), Value::Str(_)) => {
                Err(Self::symbol_to_string_error())
            }
            (Value::Str(x), other) => {
                let other_str = match other {
                    Value::Object(id) => self.object_to_coerced_string(*id),
                    Value::Iterator(_) | Value::Generator(_) => "[object Object]".to_string(),
                    Value::Promise(_) => "[object Promise]".to_string(),
                    callable if callable.is_callable() => {
                        self.function_native_source_text(module, callable)
                    }
                    _ => other.to_string(),
                };
                self.check_string_limit(x.len().saturating_add(other_str.len()))?;
                Ok(Value::Str(x.concat(&JsString::from(other_str))))
            }
            (other, Value::Str(y)) => {
                let other_str = match other {
                    Value::Object(id) => self.object_to_coerced_string(*id),
                    Value::Iterator(_) | Value::Generator(_) => "[object Object]".to_string(),
                    Value::Promise(_) => "[object Promise]".to_string(),
                    callable if callable.is_callable() => {
                        self.function_native_source_text(module, callable)
                    }
                    _ => other.to_string(),
                };
                self.check_string_limit(other_str.len().saturating_add(y.len()))?;
                Ok(Value::Str(JsString::from(other_str).concat(y)))
            }
            _ => {
                // JS coercion: non-string primitives coerce to number for +.
                // Use float coercion to handle all numeric cases properly.
                let x = Self::coerce_to_float(a).ok_or_else(|| InterpreterError::TypeError {
                    expected: "number or string".to_string(),
                    got: format!("{} + {}", a.type_name(), b.type_name()),
                })?;
                let y = Self::coerce_to_float(b).ok_or_else(|| InterpreterError::TypeError {
                    expected: "number or string".to_string(),
                    got: format!("{} + {}", a.type_name(), b.type_name()),
                })?;
                let result = x + y;
                Ok(js_number_to_value(result))
            }
        }
    }

    pub(super) fn eval_arith(
        &self,
        lhs: u32,
        rhs: u32,
        op: &str,
    ) -> Result<Value, InterpreterError> {
        Self::eval_arith_values(self.read_reg_ref(lhs)?, self.read_reg_ref(rhs)?, op)
    }

    /// `Inc`/`Dec` (bd-9vouw.119): the register's value plus `delta` of its
    /// own numeric type.
    pub(super) fn eval_step(&self, src: u32, delta: i64) -> Result<Value, InterpreterError> {
        Self::step_numeric(self.read_reg_ref(src)?, delta)
    }

    /// ToNumeric(`value`) plus `delta` (1 or -1) of the same type: a BigInt
    /// steps by `1n`, anything else by the Number 1, computed as `value -
    /// -delta`, the subtraction the earlier `x -= -1` desugar ran. A Symbol,
    /// or an object not yet converted to a primitive, is the subtraction's
    /// TypeError.
    pub(super) fn step_numeric(value: &Value, delta: i64) -> Result<Value, InterpreterError> {
        let unit = match value {
            Value::BigInt(_) => Value::BigInt(Arc::from((-delta).to_string().as_str())),
            _ => Value::Int(-delta),
        };
        Self::eval_arith_values(value, &unit, "sub")
    }

    pub(super) fn eval_div(&self, lhs: u32, rhs: u32) -> Result<Value, InterpreterError> {
        Self::eval_div_values(self.read_reg_ref(lhs)?, self.read_reg_ref(rhs)?)
    }

    pub(super) fn eval_mod(&self, lhs: u32, rhs: u32) -> Result<Value, InterpreterError> {
        self.eval_mod_operands(self.read_reg_ref(lhs)?, self.read_reg_ref(rhs)?)
    }

    pub(super) fn eval_mod_operands(
        &self,
        a: &Value,
        b: &Value,
    ) -> Result<Value, InterpreterError> {
        if let Some(result) = Self::bigint_operands(a, b, bigint_ops::BigIntBinaryOp::Rem) {
            return result;
        }

        // Share the exact integer remainder, negative-zero and overflow cases
        // with compact Number arithmetic.
        if let (Value::Int(x), Value::Int(y)) = (a, b) {
            return Ok(js_int_mod(*x, *y));
        }

        let x = Self::coerce_to_float(a).ok_or_else(|| InterpreterError::TypeError {
            expected: "number".to_string(),
            got: format!("{} % {}", a.type_name(), b.type_name()),
        })?;
        let y = Self::coerce_to_float(b).ok_or_else(|| InterpreterError::TypeError {
            expected: "number".to_string(),
            got: format!("{} % {}", a.type_name(), b.type_name()),
        })?;

        // JS modulo semantics: x % 0 = NaN
        let result = x % y;
        Ok(js_number_to_value(result))
    }

    pub(super) fn eval_exp(&self, lhs: u32, rhs: u32) -> Result<Value, InterpreterError> {
        self.eval_exp_operands(self.read_reg_ref(lhs)?, self.read_reg_ref(rhs)?)
    }

    pub(super) fn eval_exp_operands(
        &self,
        a: &Value,
        b: &Value,
    ) -> Result<Value, InterpreterError> {
        if let Some(result) = Self::bigint_operands(a, b, bigint_ops::BigIntBinaryOp::Exp) {
            return result;
        }
        let x = Self::coerce_to_float(a).ok_or_else(|| InterpreterError::TypeError {
            expected: "number".to_string(),
            got: format!("{} ** {}", a.type_name(), b.type_name()),
        })?;
        let y = Self::coerce_to_float(b).ok_or_else(|| InterpreterError::TypeError {
            expected: "number".to_string(),
            got: format!("{} ** {}", a.type_name(), b.type_name()),
        })?;

        Ok(js_number_to_value(js_exponentiate(x, y)))
    }

    pub(super) fn eval_unary_plus(&self, src: u32) -> Result<Value, InterpreterError> {
        self.eval_unary_plus_operand(self.read_reg_ref(src)?)
    }

    pub(super) fn eval_unary_plus_operand(&self, value: &Value) -> Result<Value, InterpreterError> {
        match value {
            Value::Int(n) => {
                if *n >= MIN_SAFE_INTEGER && *n <= MAX_SAFE_INTEGER {
                    Ok(Value::Int(*n))
                } else {
                    Ok(Value::Float(Float64::new(*n as f64)))
                }
            }
            Value::Float(f) => Ok(Value::Float(*f)),
            _ => {
                let number =
                    Self::coerce_to_float(value).ok_or_else(|| InterpreterError::TypeError {
                        expected: "number-coercible primitive".to_string(),
                        got: value.type_name().to_string(),
                    })?;
                Ok(js_number_to_value(number))
            }
        }
    }

    pub(super) fn eval_unary_neg(&self, src: u32) -> Result<Value, InterpreterError> {
        self.eval_unary_neg_operand(self.read_reg_ref(src)?)
    }

    pub(super) fn eval_unary_neg_operand(&self, value: &Value) -> Result<Value, InterpreterError> {
        match value {
            Value::Int(0) => Ok(Value::Float(Float64::new(-0.0))),
            Value::Int(n) => {
                if let Some(negated) = n.checked_neg() {
                    if negated >= MIN_SAFE_INTEGER && negated <= MAX_SAFE_INTEGER {
                        return Ok(Value::Int(negated));
                    }
                }
                Ok(Value::Float(Float64::new(-(*n as f64))))
            }
            Value::Float(f) => {
                let inner = f.inner();
                Ok(js_number_to_value(-inner))
            }
            Value::BigInt(digits) => Ok(Value::BigInt(Arc::from(bigint_ops::negate(digits)))),
            _ => {
                let number =
                    Self::coerce_to_float(value).ok_or_else(|| InterpreterError::TypeError {
                        expected: "number-coercible primitive".to_string(),
                        got: value.type_name().to_string(),
                    })?;
                Ok(js_number_to_value(-number))
            }
        }
    }

    /// ECMAScript `ToUint32` for a floating-point operand (ECMA-262 §7.1.7):
    /// truncate toward zero and reduce modulo 2^32. Rust's `f64 as u32` cast
    /// *saturates* (since 1.45), so any operand outside `[0, 2^32)` would clamp
    /// to `0` / `u32::MAX` instead of wrapping — wrong for JS semantics
    /// (e.g. `Math.clz32(2**32)` is `32`, not `0`; `Math.clz32(-1.5)` is `0`,
    /// not `32`). For magnitudes below 2^63 the signed cast truncates exactly
    /// and narrowing extracts the low 32 bits. The bound is strict because
    /// 2^63 itself would saturate to i64::MAX. Keep the floating remainder
    /// for larger finite inputs.
    #[inline]
    pub(super) fn js_to_uint32(value: f64) -> u32 {
        if value.abs() < -(i64::MIN as f64) {
            return value as i64 as u32;
        }
        if !value.is_finite() {
            return 0;
        }
        value.trunc().rem_euclid(4_294_967_296.0) as u32
    }

    /// ECMAScript `ToInt32` for a floating-point operand (ECMA-262 §7.1.6):
    /// `ToUint32` reinterpreted as signed. Saturating `f64 as i32` would
    /// collapse every operand whose magnitude exceeds 2^31 to `i32::MAX` —
    /// wrong for JS bitwise/shift semantics, which require modular wrapping
    /// (e.g. `(3000000000.5) | 0` is `-1294967296`, not `2147483647`).
    pub(super) fn js_to_int32(value: f64) -> i32 {
        Self::js_to_uint32(value) as i32
    }

    pub(super) fn eval_bit_not(&self, src: u32) -> Result<Value, InterpreterError> {
        self.eval_bit_not_operand(self.read_reg_ref(src)?)
    }

    pub(super) fn eval_bit_not_operand(&self, value: &Value) -> Result<Value, InterpreterError> {
        if let Value::BigInt(digits) = value {
            return Ok(Value::BigInt(Arc::from(bigint_ops::bitwise_not(digits))));
        }
        // JS bitwise ops: ToInt32 conversion
        let number = match value {
            Value::Int(n) => *n as i32,
            Value::Float(f) => Self::js_to_int32(f.inner()),
            _ => {
                let n =
                    Self::coerce_to_float(value).ok_or_else(|| InterpreterError::TypeError {
                        expected: "number-coercible primitive".to_string(),
                        got: value.type_name().to_string(),
                    })?;
                Self::js_to_int32(n)
            }
        };
        Ok(Value::Int((!number) as i64))
    }

    pub(super) fn eval_relational(
        &self,
        lhs: u32,
        rhs: u32,
        op: &str,
    ) -> Result<Value, InterpreterError> {
        self.eval_relational_operands(self.read_reg_ref(lhs)?, self.read_reg_ref(rhs)?, op)
    }

    pub(super) fn eval_relational_operands(
        &self,
        a: &Value,
        b: &Value,
        op: &str,
    ) -> Result<Value, InterpreterError> {
        // String comparison: lexicographic over exact UTF-16 code units per
        // ES2020 7.2.13 IsLessThan (bd-rdnhc; previously the derived
        // code-point/byte order, which disagrees for astral content and
        // projects lone surrogates to U+FFFD).
        if let (Value::Str(x), Value::Str(y)) = (a, b) {
            let ordering = x.utf16_cmp(y);
            let result = match op {
                "<" => ordering == Ordering::Less,
                "<=" => matches!(ordering, Ordering::Less | Ordering::Equal),
                ">" => ordering == Ordering::Greater,
                ">=" => matches!(ordering, Ordering::Greater | Ordering::Equal),
                _ => {
                    return Err(InterpreterError::TypeError {
                        expected: "relational operator".to_string(),
                        got: op.to_string(),
                    });
                }
            };
            return Ok(Value::Bool(result));
        }
        if let Some(ordering) = Self::bigint_relational_order(a, b)? {
            return Ok(Value::Bool(ordering.is_some_and(|ordering| match op {
                "<" => ordering == Ordering::Less,
                "<=" => ordering != Ordering::Greater,
                ">" => ordering == Ordering::Greater,
                _ => ordering != Ordering::Less,
            })));
        }

        // Numeric comparison using float (NaN comparisons return false)
        let x = Self::coerce_to_float(a).ok_or_else(|| InterpreterError::TypeError {
            expected: "comparable primitive".to_string(),
            got: format!("{} {op} {}", a.type_name(), b.type_name()),
        })?;
        let y = Self::coerce_to_float(b).ok_or_else(|| InterpreterError::TypeError {
            expected: "comparable primitive".to_string(),
            got: format!("{} {op} {}", a.type_name(), b.type_name()),
        })?;

        // JS: any comparison involving NaN returns false
        let result = match op {
            "<" => x < y,
            "<=" => x <= y,
            ">" => x > y,
            ">=" => x >= y,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "relational operator".to_string(),
                    got: op.to_string(),
                });
            }
        };
        Ok(Value::Bool(result))
    }

    pub(super) fn eval_equality(
        &self,
        lhs: u32,
        rhs: u32,
        strict: bool,
        negate: bool,
    ) -> Result<Value, InterpreterError> {
        let a = self.read_reg_ref(lhs)?;
        let b = self.read_reg_ref(rhs)?;
        let matches = if strict {
            Self::strict_eq_values(a, b)
        } else {
            Self::abstract_eq_values(a, b)
        };
        Ok(Value::Bool(if negate { !matches } else { matches }))
    }

    /// JavaScript strict equality (===): same type + same value.
    /// For floats: NaN !== NaN, but -0 === +0.
    pub(super) fn strict_eq_values(a: &Value, b: &Value) -> bool {
        match (a, b) {
            // Float === Float: NaN !== NaN, but -0 === +0
            (Value::Float(fa), Value::Float(fb)) => {
                let va = fa.inner();
                let vb = fb.inner();
                if va.is_nan() || vb.is_nan() {
                    false
                } else {
                    va == vb
                }
            }
            // Int === Float or Float === Int: compare as numbers
            (Value::Int(n), Value::Float(f)) | (Value::Float(f), Value::Int(n)) => {
                let fv = f.inner();
                if fv.is_nan() { false } else { *n as f64 == fv }
            }
            // All other types: use derived PartialEq
            _ => a == b,
        }
    }

    pub(super) fn eval_bitwise(
        &self,
        lhs: u32,
        rhs: u32,
        op: &str,
    ) -> Result<Value, InterpreterError> {
        self.eval_bitwise_operands(self.read_reg_ref(lhs)?, self.read_reg_ref(rhs)?, op)
    }

    pub(super) fn eval_bitwise_operands(
        &self,
        a: &Value,
        b: &Value,
        op: &str,
    ) -> Result<Value, InterpreterError> {
        if matches!(a, Value::BigInt(_)) || matches!(b, Value::BigInt(_)) {
            let bigint_op = match op {
                "&" => bigint_ops::BigIntBinaryOp::And,
                "|" => bigint_ops::BigIntBinaryOp::Or,
                "^" => bigint_ops::BigIntBinaryOp::Xor,
                "<<" => bigint_ops::BigIntBinaryOp::Shl,
                ">>" => bigint_ops::BigIntBinaryOp::Shr,
                // BigInt::unsignedRightShift throws (ES2020 6.1.6.2.11).
                _ => {
                    return Err(InterpreterError::TypeError {
                        expected: "BigInt operator other than >>>".to_string(),
                        got: op.to_string(),
                    });
                }
            };
            return Self::bigint_operands(a, b, bigint_op)
                .expect("a BigInt operand selects the BigInt path");
        }

        // JS ToInt32: truncate toward zero then reduce modulo 2^32 (wrapping,
        // not saturating — see `js_to_int32`).
        let to_i32 = |v: &Value| -> Result<i32, InterpreterError> {
            match v {
                Value::Int(n) => Ok(*n as i32),
                Value::Float(f) => Ok(Self::js_to_int32(f.inner())),
                _ => {
                    let n =
                        Self::coerce_to_float(v).ok_or_else(|| InterpreterError::TypeError {
                            expected: "number".to_string(),
                            got: v.type_name().to_string(),
                        })?;
                    Ok(Self::js_to_int32(n))
                }
            }
        };

        let x = to_i32(a)?;
        let y = to_i32(b)?;
        let shift = (y as u32) & 31;

        let result = match op {
            "&" => (x & y) as i64,
            "|" => (x | y) as i64,
            "^" => (x ^ y) as i64,
            "<<" => x.wrapping_shl(shift) as i64,
            ">>" => x.wrapping_shr(shift) as i64,
            ">>>" => (x as u32).wrapping_shr(shift) as i64,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "bitwise operator".to_string(),
                    got: op.to_string(),
                });
            }
        };
        Ok(Value::Int(result))
    }

    /// `lhs instanceof rhs`. The label is the result label of a user
    /// `Symbol.hasInstance` handler when one decided the result.
    pub(super) fn eval_instanceof(
        &mut self,
        module: &Ir3Module,
        lhs: u32,
        rhs: u32,
    ) -> Result<(Value, Option<Label>), InterpreterError> {
        let candidate = self.read_reg(lhs)?;
        let constructor = self.read_reg(rhs)?;
        // ES2020 12.10.4 InstanceofOperator step 2: GetMethod(target,
        // @@hasInstance). A user handler (typically `static
        // [Symbol.hasInstance]`) decides the result via ToBoolean. The
        // intrinsic Function.prototype[@@hasInstance] is OrdinaryHasInstance,
        // which the code below performs.
        if let Some(handler) = self.user_has_instance_handler(module, &constructor)? {
            // The intrinsic Function.prototype[@@hasInstance], found along a
            // backing object's chain, is the OrdinaryHasInstance below; no
            // guest call is needed, and it answers false for a target that
            // is not callable (bd-9vouw.268).
            if matches!(&handler, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::FunctionPrototypeHasInstance)
            {
                if !constructor.is_callable() {
                    return Ok((Value::Bool(false), None));
                }
                return Ok((
                    self.ordinary_instanceof(module, candidate, constructor)?,
                    None,
                ));
            }
            let call_labels = self.clone_isolated_call_labels_from_registers(
                Some(rhs),
                RegRange {
                    start: lhs,
                    count: 1,
                },
            )?;
            let (result, label) = self.invoke_inline_method_call_with_labels(
                Some(module),
                handler,
                constructor,
                vec![candidate],
                None,
                call_labels,
            )?;
            return Ok((Value::Bool(result.is_truthy()), Some(label)));
        }
        Ok((
            self.ordinary_instanceof(module, candidate, constructor)?,
            None,
        ))
    }

    /// A callable `Symbol.hasInstance` on an object target, or among a user
    /// function's own properties (static class members).
    pub(super) fn user_has_instance_handler(
        &mut self,
        module: &Ir3Module,
        target: &Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let backing = match target {
            Value::Object(object_id) => Some(*object_id),
            Value::Function(_)
            | Value::Closure(_)
            | Value::GeneratorFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_) => {
                self.function_own_property_object(module, target)?
            }
            Value::BuiltinFunction(builtin)
                if matches!(
                    builtin.kind,
                    BuiltinFunctionKind::GeneratedFunction
                        | BuiltinFunctionKind::NativeHttpFunction
                        | BuiltinFunctionKind::NativeNetFunction
                        | BuiltinFunctionKind::NativeChildProcessFunction
                ) =>
            {
                self.function_own_property_object(module, target)?
            }
            _ => None,
        };
        let Some(backing) = backing else {
            return Ok(None);
        };
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::HasInstance.id());
        self.optional_callable_runtime_property(Some(module), backing, &key, target.clone())
    }

    pub(super) fn ordinary_instanceof(
        &mut self,
        module: &Ir3Module,
        candidate: Value,
        constructor: Value,
    ) -> Result<Value, InterpreterError> {
        let mut constructor = constructor;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            match self.bound_function_target(&constructor)? {
                Some(target) => constructor = target,
                None => break,
            }
        }
        // ES2020 12.10.4 InstanceofOperator step 4: the target must be
        // callable, not constructible; a generator function has an object
        // `prototype` its generators inherit from (bd-9vouw.120).
        if !constructor.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable instanceof target".to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        if !candidate.is_object_like() {
            return Ok(Value::Bool(false));
        }
        // A callable proxy (bd-9vouw.132) or a callable that is no
        // constructor (generator, async and arrow functions, methods):
        // OrdinaryHasInstance reads `prototype` through [[Get]]; anything but
        // an object (an arrow's undefined) is a TypeError.
        let prototype = if Self::is_callable_proxy(&constructor)
            || !self.is_constructible_value(&constructor)
            || matches!(
                &constructor,
                Value::BuiltinFunction(builtin)
                    if matches!(
                        builtin.kind,
                        BuiltinFunctionKind::GeneratedFunction
                            | BuiltinFunctionKind::NativeHttpFunction
                            | BuiltinFunctionKind::NativeNetFunction
                            | BuiltinFunctionKind::NativeChildProcessFunction
                            | BuiltinFunctionKind::WebAssemblyConstructor
                            | BuiltinFunctionKind::IntlConstructor
                    )
            ) {
            let key = RuntimePropertyKey::String(JsString::from("prototype"));
            match self.get_v(module, &constructor, &key)? {
                Value::Object(prototype) => prototype,
                // A function is an object: `F.prototype = fn` (Test262
                // S13.2.2_A1) is searched for as that function.
                function
                    if function.is_callable() || Self::has_exotic_backing_object(&function) =>
                {
                    return Ok(Value::Bool(self.value_prototype_chain_contains(
                        Some(module),
                        &candidate,
                        &function,
                    )?));
                }
                other => {
                    return Err(InterpreterError::type_error(format!(
                        "Function has non-object prototype '{}' in instanceof check",
                        self.value_in_message(Some(module), &other)
                    )));
                }
            }
        } else if let Some((value, _)) =
            self.constructor_prototype_override(module, &constructor)?
        {
            match value {
                Value::Object(prototype) => prototype,
                function
                    if function.is_callable() || Self::has_exotic_backing_object(&function) =>
                {
                    return Ok(Value::Bool(self.value_prototype_chain_contains(
                        Some(module),
                        &candidate,
                        &function,
                    )?));
                }
                _ => {
                    return Err(InterpreterError::type_error(format!(
                        "Function has non-object prototype '{}' in instanceof check",
                        self.value_in_message(Some(module), &value)
                    )));
                }
            }
        } else {
            match constructor {
                Value::Function(func_idx) => self.ensure_function_prototype(module, func_idx)?,
                Value::Closure(closure_id) => {
                    self.closures.get(closure_id as usize).ok_or_else(|| {
                        InterpreterError::TypeError {
                            expected: "valid closure".to_string(),
                            got: format!("closure#{closure_id} not found"),
                        }
                    })?;
                    let owner_module =
                        self.foreign_closure_module(&Value::Closure(closure_id), module)?;
                    self.ensure_closure_prototype(
                        owner_module.as_deref().unwrap_or(module),
                        closure_id,
                    )?
                }
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::EventEmitterConstructor =>
                {
                    self.ensure_builtin_prototype("EventEmitter")?
                }
                // bd-9vouw.34: `x instanceof Date`, `x instanceof Promise`,
                // `x instanceof R` for a standard constructor value `R`.
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::StandardConstructor =>
                {
                    let name = Self::standard_constructor_name(&builtin)?;
                    self.ensure_builtin_prototype(name)?
                }
                Value::BuiltinFunction(builtin)
                    if Self::materialized_global_prototype_name(&builtin).is_some() =>
                {
                    let name =
                        Self::materialized_global_prototype_name(&builtin).expect("guarded above");
                    self.ensure_builtin_prototype(name)?
                }
                other => {
                    return Err(InterpreterError::TypeError {
                        expected: "function".to_string(),
                        got: other.type_name().to_string(),
                    });
                }
            }
        };

        Ok(Value::Bool(self.value_prototype_chain_contains(
            Some(module),
            &candidate,
            &Value::Object(prototype),
        )?))
    }

    pub(super) fn eval_in_operator(
        &mut self,
        module: &Ir3Module,
        lhs: u32,
        rhs: u32,
    ) -> Result<Value, InterpreterError> {
        let key_value = self.read_reg(lhs)?;
        let target = self.read_reg(rhs)?;
        // ES2020 12.10.3: a non-object right operand throws before
        // ToPropertyKey(left) runs its toString.
        if key_value.is_object_like() && !target.is_object_like() {
            return Err(self.refused_in(module, &key_value, &target));
        }
        let key_value = self.property_key_primitive(module, key_value)?;
        let key = self.executable_property_key_from_value(&key_value);
        match target {
            Value::Object(object_id) => {
                self.heap
                    .get(object_id.0 as usize)
                    .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
                self.run_pre_runtime_property_access_hook(module, object_id, &key)?;
                Ok(Value::Bool(self.proxy_aware_has_runtime_property(
                    Some(module),
                    object_id,
                    &key,
                    0,
                )?))
            }
            ref function if function.is_callable() => Ok(Value::Bool(
                self.function_has_property(module, function, &key)?,
            )),
            // Promises, generators, iterators and async objects are objects
            // without a heap backing: [[HasProperty]] sees the members their
            // [[Get]] supplies, then their prototype's chain. lodash tests
            // `Symbol.toStringTag in Object(Promise.resolve())` at load, and
            // every such `in` threw "expected object, got object".
            ref object_like @ (Value::Promise(_)
            | Value::Generator(_)
            | Value::AsyncGeneratorObject(_)
            | Value::Iterator(_)
            | Value::AsyncFunctionObject(_)) => Ok(Value::Bool(self.exotic_has_property(
                module,
                object_like,
                &key,
            )?)),
            other => Err(self.refused_in(module, &key_value, &other)),
        }
    }

    /// [[HasProperty]] follows the same authoritative backing and prototype
    /// chain as [[Get]], including null links and deleted intrinsic methods.
    pub(super) fn exotic_has_property(
        &mut self,
        module: &Ir3Module,
        object_like: &Value,
        key: &RuntimePropertyKey,
    ) -> Result<bool, InterpreterError> {
        let backing = self.exotic_property_base(Some(module), object_like)?;
        self.proxy_aware_has_runtime_property(Some(module), backing, key, 0)
    }

    /// Whether Object.prototype (allocated, or the builtins it supplies
    /// virtually) has `key`.
    pub(super) fn object_prototype_has_property(
        &mut self,
        module: &Ir3Module,
        key: &RuntimePropertyKey,
    ) -> Result<bool, InterpreterError> {
        match self.builtin_prototypes.get("Object").copied() {
            Some(object_prototype) => {
                self.proxy_aware_has_runtime_property(Some(module), object_prototype, key, 0)
            }
            None => Ok(key.as_str().is_some_and(|name| {
                name == "constructor" || Self::object_prototype_method(name).is_some()
            })),
        }
    }

    /// HasBinding(name) of the object Environment Record of a `with`
    /// statement (ES2020 8.1.1.2.1): [[HasProperty]], unless the object's
    /// @@unscopables blocks the name.
    pub(super) fn with_has_binding(
        &mut self,
        module: Option<&Ir3Module>,
        object: &Value,
        name: &Value,
    ) -> Result<bool, InterpreterError> {
        let key = self.executable_property_key_from_value(name);
        let found = match object {
            Value::Object(object_id) => {
                if let Some(module) = module {
                    self.run_pre_runtime_property_access_hook(module, *object_id, &key)?;
                }
                self.proxy_aware_has_runtime_property(module, *object_id, &key, 0)?
            }
            function if function.is_callable() => match module {
                Some(module) => self.function_has_property(module, function, &key)?,
                None => false,
            },
            _ => false,
        };
        let Value::Object(object_id) = object else {
            return Ok(found);
        };
        if !found {
            return Ok(false);
        }
        // An array inherits Array.prototype[@@unscopables] once
        // Array.prototype exists; make sure it does.
        if self
            .heap
            .get(object_id.0 as usize)
            .is_some_and(|object| object.is_array)
        {
            self.ensure_builtin_prototype("Array")?;
        }
        let unscopables_key = RuntimePropertyKey::Symbol(WellKnownSymbol::Unscopables.id());
        let unscopables = self.proxy_aware_get_runtime_property(
            module,
            *object_id,
            &unscopables_key,
            object.clone(),
            0,
        )?;
        // ES2020 8.1.1.2.1 step 5: only an object @@unscopables blocks (a
        // deleted or replaced Array.prototype[@@unscopables] blocks nothing).
        let Value::Object(unscopables_id) = unscopables else {
            return Ok(true);
        };
        let blocked =
            self.proxy_aware_get_runtime_property(module, unscopables_id, &key, unscopables, 0)?;
        Ok(!blocked.is_truthy())
    }

    /// [[HasProperty]] of a function value (ES2020 7.3.11), for `in`: its own
    /// properties (its backing object once that exists, else the standard
    /// name/length/prototype), a builtin constructor's statics, what its
    /// backing object inherits (a class's parent statics), then
    /// Function.prototype: its builtins, then the allocated object and its
    /// chain up to Object.prototype.
    pub(super) fn function_has_property(
        &mut self,
        module: &Ir3Module,
        function: &Value,
        key: &RuntimePropertyKey,
    ) -> Result<bool, InterpreterError> {
        if let Some(backing) =
            self.authoritative_standard_constructor_backing(module, function, key)?
        {
            if self
                .heap
                .get(backing.0 as usize)
                .is_some_and(|object| object.contains_own_runtime_property(key))
            {
                return Ok(true);
            }
            return match self.function_value_prototype(Some(module), function)? {
                Value::Object(prototype) => {
                    self.proxy_aware_has_runtime_property(Some(module), prototype, key, 0)
                }
                prototype if prototype.is_callable() => {
                    self.function_has_property(module, &prototype, key)
                }
                _ => Ok(false),
            };
        }
        // Once storage exists, absence is authoritative as well as presence:
        // an explicit null/custom parent must not regain intrinsic members.
        // An unmaterialized intrinsic own `prototype` keeps its lazy path.
        if self.function_property_uses_materialized_chain(module, function, key)?
            && let Some(backing) = self.own_property_holder(Some(module), function, false)?
        {
            return self.proxy_aware_has_runtime_property(Some(module), backing, key, 0);
        }
        let own = match self.function_own_property_exists(module, function, key)? {
            Some(own) => own,
            None => self.object_own_property_contains(function, &key.value()),
        };
        if own {
            return Ok(true);
        }
        if let Value::BuiltinFunction(builtin) = function
            && builtin.kind == BuiltinFunctionKind::StandardConstructor
            && let Some(name) = key.as_str()
            && !matches!(
                self.standard_constructor_property(builtin, name)?,
                Value::Undefined
            )
        {
            return Ok(true);
        }
        if key
            .as_str()
            .is_some_and(|name| Self::function_prototype_property(name).is_some())
        {
            return Ok(true);
        }
        // bd-9vouw.272: a sloppy ordinary function owns `caller` and
        // `arguments`; any other function inherits %Function.prototype%'s
        // accessors, which, like its Symbol-keyed members, exist only once it
        // is made (see primitive_prototype_get).
        let restricted = matches!(key.as_str(), Some("caller" | "arguments"));
        if restricted && self.is_sloppy_ordinary_function(module, function)? {
            return Ok(true);
        }
        if matches!(key, RuntimePropertyKey::Symbol(_)) || restricted {
            self.ensure_builtin_prototype("Function")?;
        }
        // A generator, async or async generator function's kind prototype
        // inherits from Function.prototype.
        let kind_prototype = Self::function_intrinsic_prototype_name(function)
            .and_then(|name| self.builtin_prototypes.get(name))
            .or_else(|| self.builtin_prototypes.get("Function"))
            .copied();
        if let Some(function_prototype) = kind_prototype {
            return self.proxy_aware_has_runtime_property(Some(module), function_prototype, key, 0);
        }
        self.object_prototype_has_property(module, key)
    }

    pub(super) fn derive_iteration_engine_id(
        &self,
        label: &str,
        canonical: String,
    ) -> EngineObjectId {
        let schema_id = SchemaId::from_definition(b"franken-engine.baseline.iteration-trace.v1");
        let preimage = format!("{}|{}|{}", self.trace_id, label, canonical);
        derive_id(
            ObjectDomain::EvidenceRecord,
            "baseline_interpreter.iterator_protocol",
            &schema_id,
            preimage.as_bytes(),
        )
        .unwrap_or_default()
    }

    /// Start the replay trace of one iteration, or return
    /// `UNTRACED_ITERATION` once `MAX_ITERATION_TRACES` traces exist.
    pub(super) fn start_iteration_trace(
        &mut self,
        kind: IterationKind,
        discriminator: impl FnOnce() -> String,
    ) -> usize {
        let trace_index = self.iteration_traces.len();
        if trace_index >= MAX_ITERATION_TRACES {
            return UNTRACED_ITERATION;
        }
        let discriminator = discriminator();
        let trace_id = self
            .derive_iteration_engine_id("trace", format!("{trace_index}|{}|{discriminator}", kind));
        let record_id = self.derive_iteration_engine_id(
            "record",
            format!("{trace_index}|{}|{discriminator}", kind),
        );
        self.iteration_traces
            .push(IterationTrace::new(trace_id, record_id, kind));
        trace_index
    }

    pub(super) fn iteration_ref_for_object(&self, object_id: ObjectId) -> EngineObjectId {
        self.derive_iteration_engine_id("object", object_id.0.to_string())
    }

    pub(super) fn iteration_ref_for_value(&self, value: &Value) -> EngineObjectId {
        match value {
            Value::Object(object_id) => self.iteration_ref_for_object(*object_id),
            other => {
                self.derive_iteration_engine_id("value", format!("{}|{}", other.type_name(), other))
            }
        }
    }

    pub(super) fn iterator_value_from_runtime(&self, value: &Value) -> IteratorValue {
        match value {
            Value::Undefined => IteratorValue::Undefined,
            Value::Null => IteratorValue::Null,
            Value::Bool(value) => IteratorValue::Boolean(*value),
            Value::Int(value) => IteratorValue::Integer(*value),
            Value::Float(value) => {
                let scaled = value.inner() * 1_000_000.0;
                let fixed = if scaled.is_finite() {
                    scaled.round().clamp(i64::MIN as f64, i64::MAX as f64) as i64
                } else {
                    0
                };
                IteratorValue::FixedPoint(fixed)
            }
            Value::Str(value) => IteratorValue::String(value.to_string()),
            Value::Object(object_id) => {
                IteratorValue::ObjectRef(self.iteration_ref_for_object(*object_id))
            }
            other => IteratorValue::ObjectRef(self.iteration_ref_for_value(other)),
        }
    }

    /// Whether events of `trace_index` are still recorded. Callers check it
    /// before deriving the ids an event carries.
    pub(super) fn iteration_traced(&self, trace_index: usize) -> bool {
        self.iteration_traces
            .get(trace_index)
            .is_some_and(|trace| trace.events.len() < MAX_ITERATION_TRACE_EVENTS)
    }

    pub(super) fn record_iteration_event<F>(&mut self, trace_index: usize, make_event: F)
    where
        F: FnOnce(EngineObjectId, u64) -> IterationEvent,
    {
        if let Some(trace) = self.iteration_traces.get_mut(trace_index)
            && trace.events.len() < MAX_ITERATION_TRACE_EVENTS
        {
            let event = make_event(trace.record_id.clone(), trace.events.len() as u64);
            trace.record_event(event);
        }
    }

    pub(super) fn record_for_in_iteration_next_result(
        &mut self,
        trace_index: usize,
        value: Option<Value>,
    ) {
        self.record_iteration_next_result_impl(trace_index, value, true, true);
    }

    pub(super) fn record_iteration_next_result_impl(
        &mut self,
        trace_index: usize,
        value: Option<Value>,
        exact_for_in_key: bool,
        read_value: bool,
    ) {
        if !self.iteration_traced(trace_index) {
            return;
        }
        let result = match value.as_ref() {
            Some(_) if !read_value => IteratorResult::value(IteratorValue::Unobserved),
            Some(Value::Str(value)) if exact_for_in_key => IteratorResult::value(
                IteratorValue::String(RuntimePropertyKey::String(value.clone()).diagnostic()),
            ),
            Some(value) => IteratorResult::value(self.iterator_value_from_runtime(value)),
            None => IteratorResult::done(),
        };
        let done = result.done;
        let value_for_event = result.value.clone();

        self.record_iteration_event(trace_index, |record_id, step_index| {
            make_next_event(record_id, step_index, result)
        });
        self.record_iteration_event(trace_index, |record_id, step_index| IterationEvent {
            record_id,
            step_index,
            operation: IterationOperation::IteratorComplete { done },
            completion: IterationCompletion::Normal,
        });
        if !done && read_value {
            self.record_iteration_event(trace_index, |record_id, step_index| IterationEvent {
                record_id,
                step_index,
                operation: IterationOperation::IteratorValue {
                    value: value_for_event,
                },
                completion: IterationCompletion::Normal,
            });
        }
    }

    pub(super) fn close_reason_from_ir(reason: IteratorCloseReason) -> CloseReason {
        match reason {
            IteratorCloseReason::Break => CloseReason::Break,
            IteratorCloseReason::Continue => CloseReason::Continue,
            IteratorCloseReason::Return => CloseReason::Return,
            IteratorCloseReason::Throw => CloseReason::Throw,
        }
    }

    pub(super) fn record_iterator_close_event(
        &mut self,
        trace_index: usize,
        reason: CloseReason,
        return_called: bool,
        completion: IterationCompletion,
    ) {
        self.record_iteration_event(trace_index, |record_id, step_index| {
            let mut event = make_close_event(record_id, step_index, reason, return_called);
            event.completion = completion;
            event
        });
    }

    pub(super) fn init_for_in_iterator(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        // ES2020 13.7.5.12 ForIn/OfHeadEvaluation: ToObject(exprValue), so a
        // primitive enumerates its wrapper (a string its indices).
        let callable = value.is_callable().then(|| value.clone());
        let object_id = match value {
            Value::Object(object_id) => object_id,
            // Step 7.a: an undefined or null object enumerates nothing (the
            // body never runs) and is not ToObject'd, which would throw:
            // `for (k in opts)` with `opts` omitted, preact's `h(type, null)`.
            Value::Undefined | Value::Null => {
                let empty = self.alloc_object_with_prototype(None)?;
                let trace_index =
                    self.start_iteration_trace(IterationKind::ForIn, || "nullish".to_string());
                let handle =
                    self.alloc_iterator(RuntimeIteratorState::ForIn(RuntimeForInState {
                        object_id: empty,
                        keys: Vec::new(),
                        recheck_from: 0,
                        leading: None,
                        next_index: 0,
                        deleted_keys: BTreeSet::new(),
                        done: false,
                        closed: false,
                        trace_index,
                    }))?;
                return Ok(Value::Iterator(handle));
            }
            primitive @ (Value::Str(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::Bool(_)
            | Value::BigInt(_)
            | Value::Symbol(_)) => self.alloc_primitive_wrapper(primitive)?,
            // A function's own properties live on its backing object (its
            // `name` and `length` are not enumerable), bd-9vouw.17; `Date`'s
            // and `Promise`'s on their property object, a callable proxy's
            // on its proxy (bd-9vouw.278).
            Value::BuiltinFunction(ref builtin)
                if Self::builtin_function_property_object(builtin).is_some() =>
            {
                Self::builtin_function_property_object(builtin).expect("checked by the guard")
            }
            ref function if function.is_callable() && module.is_some() => {
                let module = module.expect("checked above");
                self.ensure_function_own_property_object(module, function)?
                    .ok_or_else(|| InterpreterError::TypeError {
                        expected: "function with an own-property object".to_string(),
                        got: function.type_name().to_string(),
                    })?
            }
            // So do a promise's, generator's or iterator's; its inherited
            // ones come from its intrinsic prototype (bd-9vouw.149), or for
            // a promise a Promise subclass built, that class's (bd-9vouw.137),
            // and for a generator its function's `prototype` (bd-9vouw.120).
            ref exotic if Self::has_exotic_backing_object(exotic) && module.is_some() => {
                let module = module.expect("checked above");
                self.ensure_function_own_property_object(module, exotic)?
                    .ok_or_else(|| InterpreterError::TypeError {
                        expected: "object with an own-property object".to_string(),
                        got: exotic.type_name().to_string(),
                    })?
            }
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "object".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };

        // A function's inherited keys come from its value-level [[Prototype]]
        // (%Function.prototype%, a parent class, a function-kind intrinsic),
        // not from its backing object's link, which defaults to
        // Object.prototype (bd-9vouw.488): enumerate the backing objects of
        // the callable ancestors, then continue at the first ordinary object.
        // What follows a callable Proxy is for its handler and target to say.
        let mut leading = Vec::new();
        if let (Some(function), Some(module)) = (
            callable
                .as_ref()
                .filter(|function| !Self::is_callable_proxy(function)),
            module,
        ) {
            let mut prototype = self.function_value_prototype(Some(module), function)?;
            for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
                if !prototype.is_callable() {
                    break;
                }
                let backing = match &prototype {
                    Value::BuiltinFunction(builtin) => {
                        Self::builtin_function_property_object(builtin)
                    }
                    other => self.function_own_property_object(module, other)?,
                };
                leading.extend(backing);
                if Self::is_callable_proxy(&prototype) {
                    break;
                }
                prototype = self.function_value_prototype(Some(module), &prototype)?;
            }
            if let Value::Object(prototype) = prototype {
                leading.push(prototype);
            }
        }
        let (keys, recheck_from) =
            if let Some(keys) = self.linked_namespace_names(object_id, true)? {
                let count = keys.len();
                (keys, count)
            } else {
                self.collect_for_in_keys_continuing(module, object_id, &leading)?
            };
        let trace_index =
            self.start_iteration_trace(IterationKind::ForIn, || format!("object:{}", object_id.0));
        if self.iteration_traced(trace_index) {
            let object_ref = self.iteration_ref_for_object(object_id);
            let event_keys = keys
                .iter()
                .cloned()
                .map(|key| RuntimePropertyKey::String(key).diagnostic())
                .collect();
            self.record_iteration_event(trace_index, |record_id, step_index| {
                make_enumerate_event(record_id, step_index, object_ref, event_keys)
            });
        }
        let handle = self.alloc_iterator(RuntimeIteratorState::ForIn(RuntimeForInState {
            object_id,
            keys,
            recheck_from,
            leading: (!leading.is_empty()).then(|| Arc::from(leading)),
            next_index: 0,
            deleted_keys: BTreeSet::new(),
            done: false,
            closed: false,
            trace_index,
        }))?;
        Ok(Value::Iterator(handle))
    }

    /// Recheck a candidate against the same chain used for collection.
    /// Proxy [[GetOwnProperty]] is observable, even for an empty handler
    /// whose target may have lost the key since ownKeys.
    fn finds_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        leading: &[ObjectId],
        key: &JsString,
    ) -> Result<bool, InterpreterError> {
        let key = RuntimePropertyKey::String(key.clone());
        let mut id = object_id;
        for depth in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(object) = self.heap.get(id.0 as usize) else {
                return Ok(false);
            };
            if object.brand() == Some(PROXY_TYPE_TAG) {
                // The descriptor's label covers the property's value too, which
                // a key does not tell.
                let before = self.take_pending_hostcall_result_label();
                let fields = self.proxy_target_descriptor_fields(module, id, &key, 0)?;
                self.replace_pending_hostcall_result_label(before)?;
                if let Some(fields) = fields {
                    return Ok(fields.enumerable == Some(true));
                }
                let Some(next) = self.proxy_aware_prototype_link(module, id)? else {
                    return Ok(false);
                };
                id = next;
                continue;
            }
            if object.contains_own_runtime_property(&key) {
                return Ok(true);
            }
            // indexed_own_entries also enumerates indices outside the
            // ordinary property store on String wrappers and typed arrays.
            if let Some(name) = key.as_str() {
                if let Some(Value::Str(text)) = object.primitive_value()
                    && Self::string_has_own_property(text, name)
                {
                    return Ok(true);
                }
                if let Some(view) = &object.typed_array
                    && let Some(index) = Self::typed_array_integer_index_key(name)
                    && index < view.length
                {
                    return Ok(true);
                }
            }
            let Some(next) = leading
                .get(depth as usize)
                .copied()
                .or_else(|| self.observable_prototype_link(object, id))
            else {
                return Ok(false);
            };
            id = next;
        }
        Ok(false)
    }

    pub(super) fn advance_for_in_iterator(
        &mut self,
        module: Option<&Ir3Module>,
        iterator: Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let handle = self.expect_iterator_handle(iterator)?;
        let (trace_index, next_value) = loop {
            let RuntimeIteratorState::ForIn(state) = self.iterator_state_mut(handle)? else {
                return Err(InterpreterError::TypeError {
                    expected: "for..in iterator".to_string(),
                    got: "for..of iterator".to_string(),
                });
            };
            let trace_index = state.trace_index;
            let index = state.next_index;
            if state.closed || state.done || index >= state.keys.len() {
                state.done = true;
                break (trace_index, None);
            }
            state.next_index += 1;
            let key = state.keys[index].clone();
            if index < state.recheck_from && !state.deleted_keys.contains(&key) {
                break (trace_index, Some(Value::Str(key)));
            }
            // End the table borrow before entering a trap. The guest can
            // start more loops and grow the iterator table.
            let object_id = state.object_id;
            let leading = state.leading.clone();
            if self.finds_property(
                module,
                object_id,
                leading.as_deref().unwrap_or_default(),
                &key,
            )? {
                break (trace_index, Some(Value::Str(key)));
            }
        };
        self.record_for_in_iteration_next_result(trace_index, next_value.clone());
        Ok(next_value)
    }

    pub(super) fn prepare_for_of_state(
        &mut self,
        module: Option<&Ir3Module>,
        iterable: &Value,
    ) -> Result<RuntimeForOfInit, InterpreterError> {
        match iterable {
            Value::Iterator(handle) if module.is_none() => {
                return Ok(RuntimeForOfInit::from_existing(*handle));
            }
            Value::Generator(_) if module.is_none() => {
                return Ok(RuntimeForOfInit::from_receiver(
                    iterable.clone(),
                    Value::BuiltinFunction(BuiltinFunction::new_kind(
                        BuiltinFunctionKind::GeneratorNext,
                    )),
                ));
            }
            _ => {}
        }
        // bd-suwvw: the timers/promises setInterval iterable is an
        // engine-vended deterministic async iterable — `for await` drives it
        // through the shared for-of machinery, advancing the virtual clock
        // per step (checked before the custom @@iterator probe; the object
        // has no user-visible iterator protocol).
        if let Value::Object(object_id) = iterable
            && let Some(object) = self.heap.get(object_id.0 as usize)
            && object.brand() == Some(TIMERS_PROMISES_INTERVAL_TYPE)
            && let Some(slots) = object.timers_promises_interval_slots()
        {
            return Ok(RuntimeForOfInit::from_timers_interval(
                slots.delay_ms.max(1),
                slots.value.clone(),
            ));
        }

        // A Map's or Set's live entry list (bd-9vouw.131): entries added
        // by the loop body are visited, deleted ones are not. Only when
        // GetMethod(obj, @@iterator) would find the intrinsic method: a
        // subclass instance or an @@iterator override takes the ordinary
        // path below (quick-lru's `class QuickLRU extends Map` iterates
        // itself with its own generator).
        if let Value::Object(object_id) = iterable {
            let collection = if let Some(storage) = self
                .collection_storage_id(*object_id, "Map")
                .filter(|_| self.collection_iterates_intrinsically(*object_id, "Map"))
            {
                Some((storage, true, RuntimeTypedArrayIteratorKind::Entries))
            } else {
                self.collection_storage_id(*object_id, "Set")
                    .filter(|_| self.collection_iterates_intrinsically(*object_id, "Set"))
                    .map(|storage| (storage, false, RuntimeTypedArrayIteratorKind::Values))
            };
            if let Some((storage, is_map, kind)) = collection {
                return Ok(RuntimeForOfInit::from_collection(
                    RuntimeCollectionIterator {
                        collection: *object_id,
                        storage,
                        is_map,
                        kind,
                    },
                ));
            }
        }

        if let Some(module) = module
            && let Some(init) = self.prepare_custom_for_of_state(module, iterable)?
        {
            return Ok(init);
        }

        if module.is_some() && iterable.is_object_like() {
            // Numeric properties and length do not make an object iterable.
            // GetMethod already performed the observable lookup above; do not
            // add a second lookup or a Proxy has trap when it was nullish.
            return Err(InterpreterError::not_iterable(iterable));
        }

        let values = self.collect_for_of_values(iterable)?;
        if matches!(iterable, Value::Str(_)) {
            Ok(RuntimeForOfInit::from_string_values(values))
        } else {
            Ok(RuntimeForOfInit::from_values(values))
        }
    }

    /// Whether GetMethod(`object_id`, @@iterator) on a Map or Set (`kind`)
    /// finds the intrinsic iterator method: no object on the prototype chain
    /// up to the implicit or materialized %Map.prototype% / %Set.prototype%
    /// (a plain subclass's prototypes included) stores its own @@iterator or
    /// is a Proxy, the chain reaches that prototype, and `delete` did not
    /// remove the virtual method. Anything else (an override, a reparented
    /// collection) has to go through the lookup and call.
    pub(super) fn collection_iterates_intrinsically(
        &self,
        object_id: ObjectId,
        kind: &str,
    ) -> bool {
        let iterator = core_symbol_id(WellKnownSymbol::Iterator.id());
        let canonical = self.builtin_prototypes.get(kind).copied();
        let mut current = object_id;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(object) = self.heap.get(current.0 as usize) else {
                return false;
            };
            if object
                .properties
                .baseline_symbol_property(iterator)
                .is_some()
                || !matches!(self.proxy_record(current), Ok(None))
            {
                return false;
            }
            if Some(current) == canonical {
                break;
            }
            match object.prototype {
                Some(prototype) => current = prototype,
                // The implicit canonical prototype.
                None if !object.is_null_prototype && current == object_id => match canonical {
                    Some(prototype) => current = prototype,
                    None => break,
                },
                None => return false,
            }
        }
        if canonical.is_some_and(|prototype| prototype != current) {
            return false;
        }
        !self.canonical_virtual_property_deleted(
            kind,
            &RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id()),
        )
    }

    /// Look up the exact typed `Symbol.iterator` property. Ordinary strings
    /// such as `"@@iterator"` and `"Symbol(1)"` remain ordinary string keys;
    /// treating them as Symbols would reintroduce the identity collision this
    /// migration removes.
    pub(super) fn lookup_symbol_iterator_method(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        receiver: Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let iterator_key = RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id());
        self.optional_callable_runtime_property(module, object_id, &iterator_key, receiver)
    }

    /// What the lookup of an iterator method reported, as the context of the
    /// call. A Public label says nothing, and a context would count each value
    /// that the method reads for all it returns.
    fn lookup_context(&mut self) -> Option<Label> {
        if self.pending_hostcall_result_label == Some(Label::Public) {
            self.clear_pending_hostcall_result_label();
        }
        self.pending_hostcall_result_label.clone()
    }

    pub(super) fn prepare_custom_for_of_state(
        &mut self,
        module: &Ir3Module,
        iterable: &Value,
    ) -> Result<Option<RuntimeForOfInit>, InterpreterError> {
        if !iterable.is_object_like() {
            return Ok(None);
        }
        let receiver = iterable.clone();
        let iterator_method = self.iterator_protocol_method(
            module,
            receiver.clone(),
            &RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id()),
        )?;

        let Some(iterator_method) = iterator_method else {
            return Ok(None);
        };

        let lookup_label = self.lookup_context();
        // bd-9vouw.70: the intrinsic Array.prototype[Symbol.iterator] is not
        // called when %ArrayIteratorPrototype%.next is also unmodified. Its
        // ArrayIterator would never be visible to guest code, and its `next`
        // is the intrinsic, so the consumption record steps the array itself:
        // the same length and indexed reads that `next` performs. Calling it,
        // and then its `next` for every element, went through an isolated
        // activation that snapshotted the whole execution state.
        if let (Value::BuiltinFunction(builtin), Value::Object(object_id)) =
            (&iterator_method, iterable)
            && builtin.kind == BuiltinFunctionKind::ArrayValues
            && self.array_iterator_next_is_intrinsic()
        {
            let callback_label = self.intrinsic_array_values_label(*object_id, lookup_label);
            let label = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(&callback_label);
            self.replace_pending_hostcall_result_label(Some(label))?;
            return Ok(Some(RuntimeForOfInit::from_array(*object_id)));
        }
        let (iterator_value, callback_label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            iterator_method,
            receiver,
            Vec::new(),
            lookup_label,
        )?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&callback_label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.prepare_custom_iterator_result(module, iterator_value)
            .map(Some)
    }

    /// Whether `%ArrayIteratorPrototype%.next` is still the unmodified
    /// intrinsic `IteratorNext` with Public IFC metadata. When
    /// `%ArrayIteratorPrototype%` has never been materialized, it is
    /// necessarily unmodified.
    pub(super) fn array_iterator_next_is_intrinsic(&self) -> bool {
        let Some(&prototype_id) = self.builtin_prototypes.get(ARRAY_ITERATOR_PROTOTYPE) else {
            return true;
        };
        let next_key = RuntimePropertyKey::String(JsString::from("next"));
        if self.virtual_own_property_deleted(prototype_id, &next_key) {
            return false;
        }
        let Some(prototype) = self.heap.get(prototype_id.0 as usize) else {
            return false;
        };
        if !prototype.property_labels_is_empty()
            || self
                .object_mutation_labels
                .get(&prototype_id)
                .is_some_and(|label| *label != Label::Public)
        {
            return false;
        }
        matches!(
            prototype.own_runtime_property_value(&next_key),
            Some(Value::BuiltinFunction(builtin))
                if builtin.kind == BuiltinFunctionKind::IteratorNext
                    && builtin.bound_object.is_none()
                    && builtin.iterator_handle.is_none()
                    && builtin.module_specifier.0.as_deref() == Some(ARRAY_ITERATOR_PROTOTYPE)
        )
    }

    /// Capture the iterator's next method once. Both for-of and spread use
    /// this boundary, rather than re-reading a mutable next property per step.
    pub(super) fn prepare_custom_iterator_result(
        &mut self,
        module: &Ir3Module,
        iterator_value: Value,
    ) -> Result<RuntimeForOfInit, InterpreterError> {
        if !iterator_value.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object returned by @@iterator".to_string(),
                got: iterator_value.type_name().to_string(),
            });
        }
        let iterator_receiver = iterator_value;
        // GetIterator caches Get(iterator, "next"), not GetMethod. A missing
        // or noncallable value fails only if a consumer actually takes a step;
        // an empty pattern must still be able to close the acquired iterator.
        let next_method = self.iterator_protocol_value_property(
            Some(module),
            iterator_receiver.clone(),
            &RuntimePropertyKey::String(JsString::from("next")),
        )?;

        Ok(RuntimeForOfInit::from_receiver(
            iterator_receiver,
            next_method,
        ))
    }

    /// Get an iterator protocol member through its actual property storage.
    /// Generators and native iterators have mutable own properties and
    /// prototypes just like ordinary objects. Their internal runtime tag is
    /// not permission to skip a getter, a replacement method, or its label.
    /// Keep the original receiver when storage lives on a backing object or
    /// primitive prototype so accessors observe the same `this` as GetV.
    pub(super) fn iterator_protocol_value_property(
        &mut self,
        module: Option<&Ir3Module>,
        receiver: Value,
        key: &RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        let backing = if Self::has_exotic_backing_object(&receiver) {
            Some(self.exotic_property_base(module, &receiver)?)
        } else {
            match &receiver {
                Value::Object(id) => Some(*id),
                Value::Str(_) => Some(self.ensure_builtin_prototype("String")?),
                Value::Int(_) | Value::Float(_) => Some(self.ensure_builtin_prototype("Number")?),
                Value::Bool(_) => Some(self.ensure_builtin_prototype("Boolean")?),
                Value::BigInt(_) => Some(self.ensure_builtin_prototype("BigInt")?),
                Value::Symbol(_) => Some(self.ensure_builtin_prototype("Symbol")?),
                callable if callable.is_callable() => {
                    match self.own_property_holder(module, callable, false)? {
                        Some(backing) => Some(backing),
                        None => {
                            // Callable own metadata stays virtual until the
                            // first property write. ArrayIterator.next must
                            // still see its length without an eager backing
                            // allocation or an inherited-property shortcut.
                            if let (Some(module), Some(name)) = (module, key.as_str())
                                && let Some(value) =
                                    self.function_standard_own_value(module, callable, name)?
                            {
                                return Ok(value);
                            }
                            let prototype = self.function_value_prototype(module, callable)?;
                            self.prototype_link_for_value(module, &prototype)?.flatten()
                        }
                    }
                }
                _ => None,
            }
        };
        match backing {
            Some(backing) => self.iterator_protocol_property(module, backing, key, receiver),
            None => Ok(Value::Undefined),
        }
    }

    /// Property lookup begins at existing backing storage, whose ordinary
    /// chain owns both presence and absence. Before storage is allocated,
    /// the creation prototype supplies inherited properties directly.
    pub(super) fn exotic_property_base(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<ObjectId, InterpreterError> {
        match self.own_property_holder(module, value, false)? {
            Some(backing) => Ok(backing),
            None => self.initial_exotic_prototype_link(value),
        }
    }

    /// GetMethod for optional iterator hooks. `next` acquisition deliberately
    /// uses Get instead, so an empty destructuring pattern does not call it.
    pub(super) fn iterator_protocol_method(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        key: &RuntimePropertyKey,
    ) -> Result<Option<Value>, InterpreterError> {
        match self.iterator_protocol_value_property(Some(module), receiver.clone(), key)? {
            Value::Undefined | Value::Null => Ok(None),
            value if value.is_callable() => Ok(Some(value)),
            other => Err(InterpreterError::refused_method(&receiver, key, &other)),
        }
    }

    pub(super) fn optional_callable_runtime_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
    ) -> Result<Option<Value>, InterpreterError> {
        let value = self.iterator_protocol_property(module, object_id, key, receiver.clone())?;
        match value {
            Value::Undefined | Value::Null => Ok(None),
            value if value.is_callable() => Ok(Some(value)),
            other => Err(InterpreterError::refused_method(&receiver, key, &other)),
        }
    }

    /// bd-es2ra: resolve the ordinary-property backing object for an
    /// object-like iterator-protocol carrier. `Value::Object` is its own
    /// backing; the only function-like values with ordinary-property storage
    /// in this engine are the builtin kinds that own a property object. Every
    /// other object-like carrier has no ordinary property storage, so its
    /// protocol properties read as `undefined` — callers get `Ok(None)`.
    /// Primitives reject with the caller's TypeError expectation, matching
    /// the historical messages. Twin: core `iterator_carrier_backing_id`
    /// (which resolves through core's materialized function objects).
    pub(super) fn iterator_carrier_backing_id(
        &self,
        value: &Value,
        expected: &str,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        if !value.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: expected.to_string(),
                got: value.type_name().to_string(),
            });
        }
        Ok(match value {
            Value::Object(object_id) => Some(*object_id),
            Value::BuiltinFunction(builtin) => Self::builtin_function_property_object(builtin),
            _ => None,
        })
    }

    pub(super) fn iterator_protocol_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        self.iterator_protocol_property_at_depth(module, object_id, key, receiver, 0)
    }

    #[inline]
    fn observe_scoped_property_selection(
        &mut self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        if self.active_inline_callback_context_label.is_some() {
            self.reflect_observe_selected_property(object_id, key)?;
        }
        Ok(())
    }

    fn iterator_protocol_property_at_depth(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
        depth: u32,
    ) -> Result<Value, InterpreterError> {
        if let Some(module) = module {
            self.run_pre_runtime_property_access_hook(module, object_id, key)?;
        }
        self.observe_scoped_property_selection(object_id, key)?;
        // Most IteratorResults own both fields. Read an ordinary data slot
        // together with its label after the hook. No guest code can change it
        // before Get. Keep accessors, backing objects and recursive lookups on
        // the general path, including any observable replacement of next.
        let (direct, stored_label) = if depth == 0
            && matches!(receiver, Value::Object(id) if id == object_id)
            && key.as_str().is_some()
            && let Some((value, Some(label))) = self.ordinary_own_property_fast_read(object_id, key)
        {
            (Some(value), label)
        } else {
            (None, self.runtime_property_label(object_id, key))
        };
        // Publish before Get: a getter that throws still carries the property
        // selection provenance. Successful callback labels join this value.
        let prior_label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&stored_label);
        self.replace_pending_hostcall_result_label(Some(prior_label.clone()))?;
        self.observe_scoped_callback_result()?;
        let value = if let Some(value) = direct {
            // Repeat the same charged observation as the non-proxy Get.
            // Its failure must still run the pending-label join below.
            self.observe_scoped_property_selection(object_id, key)
                .map(|()| {
                    self.capture_property_resolution_found(key, object_id, depth);
                    value
                })
        } else {
            self.proxy_aware_get_runtime_property(module, object_id, key, receiver, depth)
        };
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&prior_label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()?;
        value
    }

    pub(super) fn iterator_result_property(
        &mut self,
        module: &Ir3Module,
        result: &Value,
        key: &str,
    ) -> Result<Value, InterpreterError> {
        // Every object-like carrier is a valid iterator result, including a
        // function or generator with observable done/value properties.
        if !result.is_object_like() {
            return Err(self.not_an_iterator_result(Some(module), result));
        }
        self.iterator_protocol_value_property(
            Some(module),
            result.clone(),
            &RuntimePropertyKey::String(JsString::from(key)),
        )
    }

    pub(super) fn iterator_result_done(
        &mut self,
        module: &Ir3Module,
        result: &Value,
    ) -> Result<bool, InterpreterError> {
        let done = self.observe_end_of_iteration(|core| {
            core.iterator_result_property(module, result, "done")
        })?;
        Ok(done.is_truthy())
    }

    /// Read what decides whether an iteration goes on. No result records
    /// that, so its own label, apart from what was observed before, counts
    /// for the run.
    fn observe_end_of_iteration<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        let before = self.take_pending_hostcall_result_label();
        let outcome = read(self);
        let observed = self.take_pending_hostcall_result_label();
        if let Some(label) = &observed {
            self.raise_run_label(label)?;
        }
        self.join_into_pending_hostcall_result_label(before)?;
        self.join_into_pending_hostcall_result_label(observed)?;
        outcome
    }

    /// The pair an array's `entries()` iterator makes for one step. `label`
    /// belongs to the element. Its index says only how many steps there were.
    fn alloc_entry_pair(
        &mut self,
        key: Value,
        value: Value,
        label: Option<Label>,
    ) -> Result<Value, InterpreterError> {
        let pair = self.alloc_array_from_values(&[key, value])?;
        if let Some(label) = label {
            self.label_argument_list(pair, &[Label::Public, label])?;
        }
        Ok(Value::Object(pair))
    }

    pub(super) fn iterator_result_value(
        &mut self,
        module: &Ir3Module,
        result: &Value,
    ) -> Result<Value, InterpreterError> {
        self.iterator_result_property(module, result, "value")
    }

    pub(super) fn init_for_of_iterator(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        let init = self.prepare_for_of_state(module, &value)?;
        self.init_iterator_from_state(value, init, IterationKind::ForOf)
    }

    pub(super) fn init_iterator_from_state(
        &mut self,
        value: Value,
        init: RuntimeForOfInit,
        kind: IterationKind,
    ) -> Result<Value, InterpreterError> {
        self.init_iterator_from_state_with_symbol(value, init, kind, IteratorSymbolKind::Iterator)
    }

    pub(super) fn init_iterator_from_state_with_symbol(
        &mut self,
        value: Value,
        init: RuntimeForOfInit,
        kind: IterationKind,
        symbol_kind: IteratorSymbolKind,
    ) -> Result<Value, InterpreterError> {
        let trace_index = self
            .start_iteration_trace(kind, || format!("iterable:{}|{}", value.type_name(), value));
        if self.iteration_traced(trace_index) {
            let iterable_ref = self.iteration_ref_for_value(&value);
            self.record_iteration_event(trace_index, |record_id, step_index| {
                make_get_iterator_event(record_id, step_index, symbol_kind, iterable_ref)
            });
        }
        let handle =
            self.alloc_iterator(RuntimeIteratorState::ForOf(Box::new(RuntimeForOfState {
                values: init.values,
                next_index: 0,
                array: init.array,
                typed_array: init.typed_array,
                collection: init.collection,
                is_string: init.is_string,
                iterator_receiver: init.iterator_receiver,
                next_method: init.next_method,
                timers_interval: init.timers_interval,
                done: false,
                closed: false,
                return_called: false,
                trace_index,
            })))?;
        Ok(Value::Iterator(handle))
    }

    pub(super) fn advance_for_of_iterator(
        &mut self,
        module: Option<&Ir3Module>,
        iterator: Value,
    ) -> Result<Option<Value>, InterpreterError> {
        self.advance_for_of_iterator_with_value_read(module, iterator, true)
    }

    /// Advance the canonical iterator once. Elisions perform IteratorStep but
    /// not IteratorValue: a custom result's `value` getter must not run.
    pub(super) fn advance_for_of_iterator_with_value_read(
        &mut self,
        module: Option<&Ir3Module>,
        iterator: Value,
        read_value: bool,
    ) -> Result<Option<Value>, InterpreterError> {
        enum ForOfStep {
            Done,
            Value(Value),
            Array {
                iterator: RuntimeArrayIterator,
                index: usize,
            },
            TypedArray {
                iterator: RuntimeTypedArrayIterator,
                index: usize,
            },
            Collection {
                iterator: RuntimeCollectionIterator,
                index: usize,
            },
            /// bd-suwvw: timers/promises interval tick — advance the virtual
            /// clock by the delay, then yield the value.
            IntervalTick {
                delay_ms: u64,
                value: Value,
            },
            Custom {
                receiver: Value,
                next_method: Value,
            },
        }

        let handle = self.expect_iterator_handle(iterator)?;
        // ES2024 23.1.5.1 %ArrayIteratorPrototype%.next: a typed array
        // iterator reads its array's current view each step, so it sees a
        // resize, and an array out of bounds is a TypeError (bd-9vouw.256).
        let fresh_typed_view = match self.iterators.get(handle as usize) {
            Some(RuntimeIteratorState::ForOf(state)) if !state.closed && !state.done => state
                .typed_array
                .as_ref()
                .and_then(|iterator| self.heap.get(iterator.object.0 as usize))
                .and_then(|object| object.typed_array.as_deref().cloned()),
            _ => None,
        };
        if let Some(view) = &fresh_typed_view {
            Self::reject_out_of_bounds_typed_array(view, "next")?;
        }
        let mut done_typed_array_buffer: Option<ObjectId> = None;
        let (trace_index, step) = match self.iterator_state_mut(handle)? {
            RuntimeIteratorState::ForOf(state) => {
                if state.closed || state.done {
                    state.done = true;
                    (state.trace_index, ForOfStep::Done)
                } else if let Some((delay_ms, value)) = state.timers_interval.clone() {
                    (
                        state.trace_index,
                        ForOfStep::IntervalTick { delay_ms, value },
                    )
                } else if let Some(next_method) = state.next_method.clone() {
                    let receiver = state.iterator_receiver.clone().ok_or_else(|| {
                        InterpreterError::TypeError {
                            expected: "custom for..of iterator receiver".to_string(),
                            got: "missing iterator receiver".to_string(),
                        }
                    })?;
                    (
                        state.trace_index,
                        ForOfStep::Custom {
                            receiver,
                            next_method,
                        },
                    )
                } else if let Some(iterator) = state.array.clone() {
                    (
                        state.trace_index,
                        ForOfStep::Array {
                            iterator,
                            index: state.next_index,
                        },
                    )
                } else if let Some(iterator) = state.collection.clone() {
                    (
                        state.trace_index,
                        ForOfStep::Collection {
                            iterator,
                            index: state.next_index,
                        },
                    )
                } else if let Some(mut iterator) = state.typed_array.clone() {
                    if let Some(view) = fresh_typed_view {
                        iterator.view = view;
                    }
                    if state.next_index >= iterator.view.length {
                        state.done = true;
                        done_typed_array_buffer = Some(iterator.view.buffer);
                        (state.trace_index, ForOfStep::Done)
                    } else {
                        let index = state.next_index;
                        state.next_index += 1;
                        (state.trace_index, ForOfStep::TypedArray { iterator, index })
                    }
                } else if let Some(value) = state.values.get(state.next_index).cloned() {
                    state.next_index += 1;
                    (state.trace_index, ForOfStep::Value(value))
                } else {
                    state.done = true;
                    (state.trace_index, ForOfStep::Done)
                }
            }
            RuntimeIteratorState::ForIn(_) => {
                return Err(InterpreterError::TypeError {
                    expected: "for..of iterator".to_string(),
                    got: "for..in iterator".to_string(),
                });
            }
        };

        let (receiver, next_method) = match step {
            ForOfStep::Done => {
                if let Some(buffer_id) = done_typed_array_buffer {
                    if let Some(size) = self.binary_size_label_ref(buffer_id).cloned() {
                        self.raise_run_label(&size)?;
                    }
                    if let Some(label) = self.binary_storage_label_ref(buffer_id).cloned()
                        && label != Label::Public
                    {
                        self.join_into_pending_hostcall_result_label(Some(label))?;
                    }
                }
                self.record_iteration_next_result_impl(trace_index, None, false, read_value);
                return Ok(None);
            }
            ForOfStep::Value(value) => {
                self.record_iteration_next_result_impl(
                    trace_index,
                    Some(value.clone()),
                    false,
                    read_value,
                );
                return Ok(Some(value));
            }
            ForOfStep::Array { iterator, index } => {
                let receiver = iterator.receiver.clone();
                if let Value::Object(object_id) = &receiver
                    && let Some(bytes) = self.binary_storage_label_ref(*object_id).cloned()
                    && bytes != Label::Public
                {
                    self.join_into_pending_hostcall_result_label(Some(bytes))?;
                }
                // A typed array iterated by Array.prototype.values / keys /
                // entries reads its view's length each step, and a view out
                // of bounds is a TypeError (ES2024 23.1.5.1 step 2.b.ii), as
                // `ta.values()` does above; it iterated as empty
                // (bd-9vouw.360).
                let typed_view = match &receiver {
                    Value::Object(object_id) => self
                        .heap
                        .get(object_id.0 as usize)
                        .and_then(|object| object.typed_array.as_deref().cloned()),
                    _ => None,
                };
                let length = if let Some(view) = typed_view {
                    Self::reject_out_of_bounds_typed_array(&view, "next")?;
                    view.length
                } else {
                    // LengthOfArrayLike performs ToPrimitive(number) before
                    // ToLength. A throwing or reentrant conversion does not
                    // advance this invocation's captured index.
                    let length = self.observe_end_of_iteration(|core| {
                        let length = core.iterator_protocol_value_property(
                            module,
                            receiver.clone(),
                            &RuntimePropertyKey::String(JsString::from("length")),
                        )?;
                        core.coerce_runtime_primitive(module, length, false)
                    })?;
                    if matches!(length, Value::BigInt(_) | Value::Symbol(_)) {
                        return Err(InterpreterError::TypeError {
                            expected: "number-compatible array-like length".to_string(),
                            got: length.type_name().to_string(),
                        });
                    }
                    let length = Self::coerce_to_float(&length).unwrap_or(f64::NAN);
                    if length.is_nan() || length <= 0.0 {
                        0
                    } else {
                        length.floor().min(9_007_199_254_740_991.0) as usize
                    }
                };
                if index >= length {
                    if let RuntimeIteratorState::ForOf(state) = self.iterator_state_mut(handle)? {
                        state.done = true;
                    }
                    self.record_iteration_next_result_impl(trace_index, None, false, read_value);
                    return Ok(None);
                }
                // Advance before the indexed Get, as ArrayIterator.next does.
                // A throwing getter must not make a later next retry that key.
                if let RuntimeIteratorState::ForOf(state) = self.iterator_state_mut(handle)? {
                    state.next_index =
                        index
                            .checked_add(1)
                            .ok_or_else(|| InterpreterError::RangeError {
                                message: "array iterator index exceeds the platform range"
                                    .to_string(),
                            })?;
                }
                let index_value =
                    Value::Int(
                        i64::try_from(index).map_err(|_| InterpreterError::RangeError {
                            message: "array iterator index exceeds the integer range".to_string(),
                        })?,
                    );
                let key = RuntimePropertyKey::String(JsString::from(index.to_string()));
                let value = match iterator.kind {
                    RuntimeTypedArrayIteratorKind::Keys => index_value,
                    RuntimeTypedArrayIteratorKind::Values => {
                        self.iterator_protocol_value_property(module, receiver, &key)?
                    }
                    RuntimeTypedArrayIteratorKind::Entries => {
                        let before = self.take_pending_hostcall_result_label();
                        let element = self.iterator_protocol_value_property(module, receiver, &key);
                        let observed = self.take_pending_hostcall_result_label();
                        self.join_into_pending_hostcall_result_label(before)?;
                        match element {
                            Ok(element) => self.alloc_entry_pair(index_value, element, observed)?,
                            Err(error) => {
                                self.join_into_pending_hostcall_result_label(observed)?;
                                return Err(error);
                            }
                        }
                    }
                };
                self.record_iteration_next_result_impl(
                    trace_index,
                    Some(value.clone()),
                    false,
                    read_value,
                );
                return Ok(Some(value));
            }
            ForOfStep::Collection { iterator, index } => {
                // Exhaustion is a membership observation too. An empty private
                // collection reached through a public alias retains its owner
                // label even though no entry value is produced.
                self.observe_collection_state_label(iterator.collection)?;
                // The entry at `index` of the live insertion order; past its
                // end the iterator is done for good, even if entries are
                // added later (ES2020 23.1.5.2.1 step 12).
                let Some((repr, stored)) = self.collection_entry_at(iterator.storage, index) else {
                    if let RuntimeIteratorState::ForOf(state) = self.iterator_state_mut(handle)? {
                        state.done = true;
                    }
                    self.record_iteration_next_result_impl(trace_index, None, false, read_value);
                    return Ok(None);
                };
                if let RuntimeIteratorState::ForOf(state) = self.iterator_state_mut(handle)? {
                    state.next_index = index.saturating_add(1);
                    // Both explicit iterators and for-of reach this step.
                    // A delete or clear may have rewound us to zero since
                    // the last step. Register before allocating an entry pair.
                    if index == 0 {
                        self.collection_iterators
                            .entry(iterator.storage)
                            .or_default()
                            .insert(handle);
                    }
                }
                let value = if iterator.is_map {
                    let key = Self::collection_key_from_repr(&repr);
                    match iterator.kind {
                        RuntimeTypedArrayIteratorKind::Keys => key,
                        RuntimeTypedArrayIteratorKind::Values => stored,
                        RuntimeTypedArrayIteratorKind::Entries => {
                            Value::Object(self.alloc_array_from_values(&[key, stored])?)
                        }
                    }
                } else if iterator.kind == RuntimeTypedArrayIteratorKind::Entries {
                    Value::Object(self.alloc_array_from_values(&[stored.clone(), stored])?)
                } else {
                    stored
                };
                self.record_iteration_next_result_impl(
                    trace_index,
                    Some(value.clone()),
                    false,
                    read_value,
                );
                return Ok(Some(value));
            }
            ForOfStep::TypedArray { iterator, index } => {
                let storage_label = self.binary_storage_label(iterator.view.buffer);
                let label = self
                    .pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public)
                    .join(&storage_label);
                self.replace_pending_hostcall_result_label(Some(label))?;
                let element = self.with_array_buffer_bytes(iterator.view.buffer, |bytes| {
                    Self::read_typed_array_element_bytes(&iterator.view, bytes, index)
                })??;
                let value = match iterator.kind {
                    RuntimeTypedArrayIteratorKind::Entries => {
                        let index =
                            i64::try_from(index).map_err(|_| InterpreterError::TypeError {
                                expected: "typed-array iterator index within i64".to_string(),
                                got: index.to_string(),
                            })?;
                        Value::Object(self.alloc_array_from_values(&[Value::Int(index), element])?)
                    }
                    RuntimeTypedArrayIteratorKind::Keys => {
                        Value::Int(i64::try_from(index).map_err(|_| {
                            InterpreterError::TypeError {
                                expected: "typed-array iterator index within i64".to_string(),
                                got: index.to_string(),
                            }
                        })?)
                    }
                    RuntimeTypedArrayIteratorKind::Values => element,
                };
                self.record_iteration_next_result_impl(
                    trace_index,
                    Some(value.clone()),
                    false,
                    read_value,
                );
                return Ok(Some(value));
            }
            ForOfStep::IntervalTick { delay_ms, value } => {
                // bd-suwvw: one deterministic interval tick — the "await"
                // between iterations is modeled as a virtual-clock advance.
                let now = self.event_loop.clock.now_ms();
                self.event_loop
                    .clock
                    .advance_to(now.saturating_add(delay_ms));
                self.record_iteration_next_result_impl(
                    trace_index,
                    Some(value.clone()),
                    false,
                    read_value,
                );
                return Ok(Some(value));
            }
            ForOfStep::Custom {
                receiver,
                next_method,
            } => (receiver, next_method),
        };
        let module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: "module-backed iterator.next dispatch".to_string(),
            got: "missing module context".to_string(),
        })?;
        let lookup_label = self.lookup_context();
        let (result, callback_label) = self.invoke_callback(
            Some(module),
            next_method,
            receiver,
            Vec::new(),
            lookup_label,
            CallbackResult::Steps,
        )?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&callback_label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        if self.iterator_result_done(module, &result)? {
            if let RuntimeIteratorState::ForOf(state) = self.iterator_state_mut(handle)? {
                state.done = true;
            }
            self.record_iteration_next_result_impl(trace_index, None, false, read_value);
            Ok(None)
        } else {
            let value = if read_value {
                self.iterator_result_value(module, &result)?
            } else {
                Value::Undefined
            };
            self.record_iteration_next_result_impl(
                trace_index,
                Some(value.clone()),
                false,
                read_value,
            );
            Ok(Some(value))
        }
    }

    /// Map a host [`InterpreterError`] to the JS error-constructor name it
    /// should surface as when it escapes into a JS `try`/`catch` block
    /// (bd-8enww.4.3). Returns `None` for engine faults and resource limits
    /// (budget, memory, cancellation, containment, …) which must NOT be
    /// swallowed by untrusted `catch` blocks — those keep propagating as host
    /// errors to the eval boundary. A stack overflow is a RangeError, as in
    /// every JS engine (bd-9vouw.72): catching one unwinds the frames it
    /// counted, so the depth limit still holds for whatever runs next.
    pub(super) fn js_catchable_error_name(err: &InterpreterError) -> Option<&'static str> {
        match err {
            // Language type errors: `null.x`, bad receivers, non-callable
            // calls, and "assignment to constant variable" all surface as
            // `TypeError` in JS.
            InterpreterError::TypeError { .. }
            | InterpreterError::ConstAssignment { .. }
            | InterpreterError::DynamicImportAttributeRejected { .. }
            | InterpreterError::RequireSpecifierNotString { .. } => Some("TypeError"),
            InterpreterError::RangeError { .. } | InterpreterError::StackOverflow { .. } => {
                Some("RangeError")
            }
            InterpreterError::HostFilesystem { code, .. } => {
                Some(fs_error::FailedFsCall::error_name(code))
            }
            InterpreterError::HostProcess { .. } => Some("Error"),
            // Temporal-dead-zone access of a `let`/`const` binding is a
            // `ReferenceError` per ES semantics.
            InterpreterError::UninitializedBinding { .. }
            | InterpreterError::UndefinedBinding { .. } => Some("ReferenceError"),
            _ => None,
        }
    }

    /// Whether an error ends the entire guest execution rather than one
    /// JavaScript activation. This shares the catch boundary used by the VM:
    /// engine faults, resource limits, cancellation, capability denials and
    /// containment must not be converted into deferred guest cleanup work.
    pub(super) fn stops_guest_execution(error: &InterpreterError) -> bool {
        !matches!(
            error,
            InterpreterError::Halted | InterpreterError::UncaughtException { .. }
        ) && Self::js_catchable_error_name(error).is_none()
    }

    /// Name the callee when a call or `new` failed because its own callee
    /// cannot be called: `o.f`, as the source spells it. An error from inside
    /// the callee, or about an argument, keeps its text.
    pub(super) fn name_failed_callee(
        &self,
        module: &Ir3Module,
        error: InterpreterError,
    ) -> InterpreterError {
        if let Some(named) = self.name_failed_operand(module, &error) {
            return named;
        }
        let InterpreterError::TypeError { expected, got } = error else {
            return error;
        };
        let constructs = match module.instructions.get(self.ip) {
            Some(Ir3Instruction::Construct { .. }) => true,
            Some(Ir3Instruction::HostCall { capability, .. }) => {
                capability.0 == "builtin:ReflectConstruct"
            }
            _ => false,
        };
        let callee = match module.instructions.get(self.ip) {
            Some(
                Ir3Instruction::Call { callee, .. }
                | Ir3Instruction::CallMethod { callee, .. }
                | Ir3Instruction::Construct { callee, .. },
            ) => Some(*callee),
            // Spread arguments: the callee is the first argument.
            Some(Ir3Instruction::HostCall { args, .. }) => Some(args.start),
            _ => None,
        };
        let failed = matches!(
            expected.as_str(),
            "function"
                | "callable"
                | "constructor"
                | "constructor function"
                | "constructible function"
        ) && callee
            .and_then(|callee| self.read_reg(callee).ok())
            .is_some_and(|callee| {
                if constructs {
                    !self.is_constructible_value(&callee) || got.ends_with(" is not a constructor")
                } else {
                    !callee.is_callable()
                }
            });
        let got = match module.callee_at(self.ip).filter(|_| failed) {
            Some(text) if constructs => format!("{got} (constructing '{text}')"),
            Some(text) => format!("{got} (calling '{text}')"),
            None => got,
        };
        InterpreterError::TypeError { expected, got }
    }

    /// Remember where an engine error left the program. The run loop closest
    /// to it calls first; the loops around it, which only know the call they
    /// were in, see the same error with no instruction run since.
    pub(super) fn note_failure_place(&mut self, error: &InterpreterError) {
        if matches!(
            error,
            InterpreterError::UncaughtException { .. } | InterpreterError::Halted
        ) || self.failure_place.as_deref().is_some_and(|noted| {
            noted.instructions_executed == self.instructions_executed && noted.error == *error
        }) {
            return;
        }
        self.failure_place = Some(Box::new(FailurePlace {
            instructions_executed: self.instructions_executed,
            error: error.clone(),
            frames: self.longest_stack(),
        }));
    }

    /// Build a JS error object (name/message/stack) for a host
    /// [`InterpreterError`] so it can be bound as the catch parameter when a
    /// native runtime error is caught by JS `try`/`catch` (bd-8enww.4.3). The
    /// `message` preserves the interpreter's diagnostic string so logs can
    /// still distinguish the originating fault; a stack overflow carries the
    /// message code tests for (`Maximum call stack size exceeded`).
    pub(super) fn native_error_to_thrown_value(
        &mut self,
        err: &InterpreterError,
    ) -> Result<Value, InterpreterError> {
        let name = Self::js_catchable_error_name(err).unwrap_or("Error");
        let message = match err {
            InterpreterError::StackOverflow { .. } => {
                "Maximum call stack size exceeded".to_string()
            }
            // The message already is the JavaScript text ("Invalid time
            // value"); the Display prefix is for host diagnostics.
            InterpreterError::RangeError { message }
            | InterpreterError::DynamicImportAttributeRejected { message, .. }
            | InterpreterError::HostFilesystem {
                message,
                call: Some(_),
                ..
            } => message.clone(),
            InterpreterError::UninitializedBinding { name } if name == "this" => {
                "Must call super constructor in derived class before accessing 'this' or \
                 returning from derived constructor"
                    .to_string()
            }
            InterpreterError::UninitializedBinding { name } => format!(
                "Cannot access '{}' before initialization",
                crate::lowering_pipeline::binding_diagnostic_name(name)
            ),
            InterpreterError::ConstAssignment { .. } => {
                "Assignment to constant variable.".to_string()
            }
            InterpreterError::RequireSpecifierNotString { got } => {
                format!("The \"id\" argument must be of type string. Received {got}")
            }
            _ => err
                .javascript_type_error()
                .unwrap_or_else(|| err.to_string()),
        };
        // Only the name of a `SystemError` is special; its class is `Error`.
        let class = if name == "SystemError" { "Error" } else { name };
        let shown_code = match err {
            InterpreterError::HostFilesystem { code, .. }
            | InterpreterError::DynamicImportAttributeRejected { code, .. } => Some(code.as_str()),
            InterpreterError::RequireSpecifierNotString { .. } => Some("ERR_INVALID_ARG_TYPE"),
            InterpreterError::TypeError { .. } if message.starts_with(node_errors::WRONG_THIS) => {
                Some("ERR_INVALID_THIS")
            }
            _ => None,
        };
        let prototype = self.ensure_builtin_prototype(class)?;
        let error_id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error_id, name, message)?;
        self.restore_failure_stack(error_id, err)?;
        let failed_call = match err {
            InterpreterError::HostFilesystem { call, .. } => call.as_deref(),
            _ => None,
        };
        if let Some(call) = failed_call {
            self.set_object_property(error_id, "errno".to_string(), Value::Int(call.errno))?;
        }
        if let Some(code) = shown_code {
            self.show_error_code(error_id, code)?;
        }
        if let Some(call) = failed_call {
            let fields = [
                ("syscall", Some(&call.syscall)),
                ("path", call.path.as_ref()),
                ("dest", call.dest.as_ref()),
            ];
            for (field, text) in fields {
                if let Some(text) = text {
                    self.set_object_property(
                        error_id,
                        field.to_string(),
                        Value::str(text.as_str()),
                    )?;
                }
            }
        }
        if let InterpreterError::HostProcess {
            code,
            status,
            signal,
            stdout,
            stderr,
            ..
        } = err
        {
            let code_value = if code == "CHILD_PROCESS_EXIT" {
                status.map_or(Value::Null, |status| Value::Int(i64::from(status)))
            } else {
                Value::str(code.as_str())
            };
            let stdout = self.process_output_value(stdout, None)?;
            let stderr = self.process_output_value(stderr, None)?;
            self.set_object_property(error_id, "code".to_string(), code_value)?;
            self.set_object_property(
                error_id,
                "status".to_string(),
                status.map_or(Value::Null, |status| Value::Int(i64::from(status))),
            )?;
            self.set_object_property(
                error_id,
                "signal".to_string(),
                signal.map_or(Value::Null, |signal| Value::Int(i64::from(signal))),
            )?;
            self.set_object_property(error_id, "stdout".to_string(), stdout)?;
            self.set_object_property(error_id, "stderr".to_string(), stderr)?;
        }
        Ok(Value::Object(error_id))
    }

    /// `AggregateError(errors, message, options)` (ES2021 20.5.7.1.1,
    /// bd-9vouw.75). `new` and a plain call construct alike.
    pub(super) fn construct_aggregate_error(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.construct_error_below(module, "AggregateError", args, None)
    }

    /// Steps 3-7: `message` and `cause` as for the other native errors (they
    /// are the second and third arguments here), then `errors` =
    /// IterableToList(errors) as an own non-enumerable array. A non-iterable
    /// `errors` is a TypeError, not an array-like.
    pub(super) fn initialize_aggregate_error(
        &mut self,
        module: Option<&Ir3Module>,
        error_id: ObjectId,
        args: RegRange,
        kind: NativeErrorKind,
        below: Option<StackFunction>,
    ) -> Result<(), InterpreterError> {
        let message_args = RegRange {
            start: args.start.saturating_add(1),
            count: args.count.saturating_sub(1),
        };
        let (message, msg_label) = self.error_message_with_label_from_args(module, message_args)?;
        self.initialize_error_object_with_label(error_id, kind, message, &msg_label, below)?;
        self.install_error_cause(module, error_id, message_args)?;
        let prior_pending = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&msg_label);
        let errors = self.iterable_to_array(
            module,
            RegRange {
                start: args.start,
                count: args.count.min(1),
            },
        )?;
        let key = RuntimePropertyKey::String(JsString::from("errors"));
        let mut label = self.clone_active_execution_context_label()?;
        if args.count > 0 {
            label = label.join(self.get_register_label(args.start)?);
        }
        if let Some(iteration_label) = self.take_pending_hostcall_result_label() {
            label = label.join(&iteration_label);
        }
        self.set_own_runtime_property_label(error_id, &key, &label)?;
        if label != Label::Public {
            self.join_object_mutation_label(error_id, &label)?;
        }
        self.set_object_property(error_id, "errors".to_string(), errors)?;
        let combined_pending = prior_pending.join(&label);
        if combined_pending != Label::Public {
            self.replace_pending_hostcall_result_label(Some(combined_pending))?;
        }
        self.set_own_property_attributes(error_id, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)
    }

    /// `builtin:Error` / `builtin:TypeError` / … hostcall arms (bd-bg9l1.27.10).
    pub(super) fn construct_error_object(
        &mut self,
        module: Option<&Ir3Module>,
        name: &str,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.construct_error_below(module, name, args, None)
    }

    /// A native error whose stack starts below the newest call of `below`.
    pub(super) fn construct_error_below(
        &mut self,
        module: Option<&Ir3Module>,
        name: &str,
        args: RegRange,
        below: Option<StackFunction>,
    ) -> Result<Value, InterpreterError> {
        if name == "AggregateError" {
            let prototype = self.ensure_builtin_prototype(name)?;
            let error_id = self.alloc_object_with_prototype(Some(prototype))?;
            let kind = NativeErrorKind::AggregateError;
            self.initialize_aggregate_error(module, error_id, args, kind, below)?;
            return Ok(Value::Object(error_id));
        }
        let (message, msg_label) = self.error_message_with_label_from_args(module, args)?;
        let prototype = self.ensure_builtin_prototype(name)?;
        let error_id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_object_with_label(
            error_id,
            NativeErrorKind::from_intrinsic_name(name),
            message,
            &msg_label,
            below,
        )?;
        self.install_error_cause(module, error_id, args)?;
        if msg_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(msg_label))?;
        }

        Ok(Value::Object(error_id))
    }

    /// ES2022 20.5.8.1 InstallErrorCause: when the second constructor
    /// argument is an object that has a `cause` (own or inherited), the error
    /// gets an own non-enumerable `cause`. HasProperty precedes Get, so Proxy
    /// traps, inherited accessors and abrupt completions remain observable.
    /// Function, promise and iterator carriers are objects here too.
    pub(super) fn install_error_cause(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        args: RegRange,
    ) -> Result<(), InterpreterError> {
        if args.count < 2 {
            return Ok(());
        }
        let options_register = args.start + 1;
        let options = self.read_reg(options_register)?;
        if !options.is_object_like() {
            return Ok(());
        }
        let key = RuntimePropertyKey::String(JsString::from("cause"));
        let caller_exec_ctx = self.clone_active_execution_context_label()?;
        let observation = self.begin_property_observation([options_register])?;
        let mut published_presence_label = Label::Public;
        let mut presence_roots: [Option<ObjectId>; 2] = [None, None];
        // The new error is still a native local. Request collection through
        // the callback boundary so it pins both these values and the caller's
        // isolated execution snapshot. A direct GC arm here would miss that
        // snapshot. Has and Get each need their own one-call request.
        let mut held = self.gc_nested_request.take().unwrap_or_default();
        held.extend([Value::Object(object_id), options.clone()]);
        let outcome = (|| {
            self.json_charge_work()?;
            let has_cause = self.with_gc_nested_request(held.clone(), |core| {
                let backing = core.own_property_holder(module, &options, false)?;
                presence_roots[0] = backing;
                if let Some(backing) = backing {
                    if let Some(module) = module {
                        core.run_pre_runtime_property_access_hook(module, backing, &key)?;
                    }
                    core.reflect_observe_selected_property(backing, &key)?;
                }
                // An exotic may inherit without ever allocating own storage.
                // Observe that selection before HasProperty, including a Proxy
                // prototype whose has trap returns false or throws.
                let inherited = if let Some(module) = module {
                    if Self::has_exotic_backing_object(&options) && backing.is_none() {
                        core.exotic_prototype_link(Some(module), &options)?
                    } else if options.is_callable() && backing.is_none() {
                        let prototype = core.function_value_prototype(Some(module), &options)?;
                        core.prototype_link_for_value(Some(module), &prototype)?
                            .flatten()
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some(inherited) = inherited
                    && Some(inherited) != backing
                {
                    presence_roots[1] = Some(inherited);
                    core.reflect_observe_selected_property(inherited, &key)?;
                }
                let has_cause = match (&options, module) {
                    (Value::Object(options), _) => {
                        core.proxy_aware_has_runtime_property(module, *options, &key, 0)?
                    }
                    (function, Some(module)) if function.is_callable() => {
                        core.function_has_property(module, function, &key)?
                    }
                    (exotic, Some(module)) if Self::has_exotic_backing_object(exotic) => {
                        core.exotic_has_property(module, exotic, &key)?
                    }
                    _ => match backing {
                        Some(backing) => {
                            core.proxy_aware_has_runtime_property(module, backing, &key, 0)?
                        }
                        None => false,
                    },
                };
                Ok::<bool, InterpreterError>(has_cause)
            })?;
            let has_callback_label = self.pending_hostcall_result_label.clone();
            self.observe_scoped_callback_result()?;
            let mut presence_label =
                caller_exec_ctx.join(self.get_register_label(options_register)?);
            if let Some(callback_label) = has_callback_label {
                presence_label = presence_label.join(&callback_label);
            }
            let mut asked_proxy = Self::is_callable_proxy(&options);
            for root in presence_roots.into_iter().flatten() {
                let mut current = root;
                for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
                    if let Some(storage) = self.binary_storage_label_ref(current) {
                        presence_label = presence_label.join(storage);
                    }
                    if let Some((target, _, false)) = self.proxy_record(current)? {
                        asked_proxy = true;
                        current = target;
                        continue;
                    }
                    let Some(obj) = self.heap.get(current.0 as usize) else {
                        break;
                    };
                    match self.observable_prototype_link(obj, current) {
                        Some(proto) => current = proto,
                        None => break,
                    }
                }
            }
            published_presence_label = presence_label.clone();
            if asked_proxy {
                // Its answer decided whether the error has a `cause`.
                self.raise_run_label(&presence_label)?;
            }
            if !has_cause {
                return Ok(());
            }
            // HasProperty may have changed the selected descriptor or its
            // prototype. Read it again with the original options receiver.
            let cause = self.with_gc_nested_request(held, |core| {
                // The value only moves into the error, with its label.
                if let Value::Object(id) = &options
                    && core.own_getter(*id, &key).is_some()
                {
                    if let Some(module) = module {
                        core.run_pre_runtime_property_access_hook(module, *id, &key)?;
                    }
                    let chosen = core
                        .get_register_label(options_register)?
                        .join(&caller_exec_ctx);
                    if let Some((cause, label)) =
                        core.copied_from_getter(module, *id, &key, options.clone(), &chosen)?
                    {
                        core.join_into_pending_hostcall_result_label(Some(label))?;
                        return Ok(cause);
                    }
                }
                core.iterator_protocol_value_property(module, options.clone(), &key)
            })?;
            self.observe_scoped_callback_result()?;
            let mut label = self.json_parse_context_label()?;
            if let Value::Object(options_id) = &options {
                label = label.join(&self.runtime_property_label(*options_id, &key));
            }
            label = label.join(&presence_label);
            self.set_own_runtime_property_label(object_id, &key, &label)?;
            if label != Label::Public {
                self.join_object_mutation_label(object_id, &label)?;
            }
            self.set_object_property(object_id, "cause".to_string(), cause)?;
            self.set_own_property_attributes(object_id, &key, NON_ENUMERABLE_DATA_ATTRIBUTES)
        })();
        // Use write-observation teardown so errors retain the full observed
        // provenance (including `cause`'s value label), while success only
        // publishes the structural `presence_label` onto the Error handle
        // instead of over-tainting independent siblings like `error.message`.
        self.finish_property_write_observation(observation, outcome)?;
        if published_presence_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(published_presence_label))?;
        }
        Ok(())
    }

    pub(super) fn initialize_error_object_with_label(
        &mut self,
        object_id: ObjectId,
        kind: NativeErrorKind,
        message: Option<JsString>,
        message_label: &Label,
        below: Option<StackFunction>,
    ) -> Result<(), InterpreterError> {
        let has_message = message.is_some();
        self.initialize_error_object(object_id, kind, message, below)?;
        if has_message && message_label != &Label::Public {
            self.set_own_runtime_property_label(
                object_id,
                &RuntimePropertyKey::String(JsString::from("message")),
                message_label,
            )?;
            self.join_object_mutation_label(object_id, message_label)?;
        }
        Ok(())
    }

    /// An engine-raised error named `name` (native faults, host errors). Its
    /// prototype normally supplies `name`; an own non-enumerable `name` is
    /// added only when the inherited one differs.
    pub(super) fn initialize_error_like_object(
        &mut self,
        object_id: ObjectId,
        name: &str,
        message: String,
    ) -> Result<(), InterpreterError> {
        let inherited = matches!(
            self.chain_data_property(object_id, "name"),
            Some(Value::Str(inherited)) if inherited.as_ref() == name
        );
        if !inherited {
            self.set_object_property(object_id, "name".to_string(), Value::str(name))?;
            self.set_own_property_attributes(
                object_id,
                &RuntimePropertyKey::String(JsString::from("name")),
                NON_ENUMERABLE_DATA_ATTRIBUTES,
            )?;
        }
        self.initialize_error_object(
            object_id,
            NativeErrorKind::from_intrinsic_name(name),
            Some(message.into()),
            None,
        )
    }

    /// ES2020 19.5.1.1 steps 3-4: an own non-enumerable `message` when one was
    /// given, plus V8's own non-enumerable `stack`. `name` stays inherited, so
    /// `JSON.stringify(err)` is `{}` and a subclass's prototype `name` shows.
    /// The stack starts below the newest call of `below`.
    pub(super) fn initialize_error_object(
        &mut self,
        object_id: ObjectId,
        kind: NativeErrorKind,
        message: Option<JsString>,
        below: Option<StackFunction>,
    ) -> Result<(), InterpreterError> {
        let index = object_id.0 as usize;
        if self.heap.get(index).is_none() {
            return Err(InterpreterError::ObjectNotFound { id: object_id.0 });
        }
        self.mutate_heap(|heap| heap[index].rare_mut().error_data = Some(kind));
        // V8 places the implementation-defined stack before the standard
        // properties. Keep their order contiguous.
        self.set_error_stack(object_id, below)?;
        if let Some(message) = message {
            self.set_object_property(object_id, "message".to_string(), Value::Str(message))?;
            self.set_own_property_attributes(
                object_id,
                &RuntimePropertyKey::String(JsString::from("message")),
                NON_ENUMERABLE_DATA_ATTRIBUTES,
            )?;
        }
        Ok(())
    }

    pub(super) fn alloc_iterator_result_object(
        &mut self,
        next_value: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        self.alloc_iterator_result_object_with_label(next_value, &Label::Public, &Label::Public)
    }

    pub(super) fn alloc_iterator_result_object_with_label(
        &mut self,
        next_value: Option<Value>,
        value_label: &Label,
        done_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let (value, done) = match next_value {
            Some(value) => (value, false),
            None => (Value::Undefined, true),
        };
        let result_id = self.create_iterator_result_object(value, &Label::Public, done)?;
        let combined_value_label = value_label.join(done_label);
        if combined_value_label != Label::Public {
            self.set_own_runtime_property_label(
                result_id,
                &RuntimePropertyKey::String(JsString::from("value")),
                &combined_value_label,
            )?;
            self.join_object_mutation_label(result_id, &combined_value_label)?;
        }
        if done_label != &Label::Public {
            self.set_own_runtime_property_label(
                result_id,
                &RuntimePropertyKey::String(JsString::from("done")),
                done_label,
            )?;
        }
        Ok(Value::Object(result_id))
    }

    // =====================================================================
    // E4.T3 (`bd-fqlfw.4.3`): String.prototype family — intrinsic-table
    // generated dispatch, coexisting with the legacy `BuiltinFunctionKind`
    // match arms.
    //
    // The `string_*_impl` fns below hold the family's semantics in exactly one
    // place: the legacy exec arms in `dispatch_builtin_function` delegate to
    // them after the same receiver coercion, and the table-driven path
    // (`dispatch_string_intrinsic`) reaches the same fns through the generated
    // glue (`intrinsics_table::string_prototype::ROWS` + `generate_glue`).
    // Parity between the two routes is asserted by
    // `string_intrinsic_table_parity_tests`. The flip that retires the legacy
    // arms is migration-plan step 5 and is NOT part of this change.
    // =====================================================================

    /// Generated glue for the String.prototype family table, built once.
    ///
    /// Returns `None` if the table fails codegen or cross-artifact
    /// verification. During coexist the legacy arms still serve production
    /// dispatch, so a broken table degrades to legacy behavior; the parity
    /// tests assert the glue builds, making breakage loud at CI time. The
    /// flip (migration-plan step 5) upgrades this to fail-closed.
    #[allow(dead_code)] // production caller lands at the family flip (E4 step 5)
    pub(super) fn string_family_glue() -> Option<&'static GeneratedGlue<'static>> {
        static GLUE: OnceLock<Option<GeneratedGlue<'static>>> = OnceLock::new();
        GLUE.get_or_init(|| {
            let glue = generate_glue(crate::intrinsics_table::string_prototype::ROWS).ok()?;
            glue.verify().ok()?;
            Some(glue)
        })
        .as_ref()
    }

    /// Resolve a row's declared `impl_fn` identifier to its hand-written
    /// semantic fn. ONE mechanical line per method, colocated here — versus
    /// the five scattered edit sites of the legacy seam. A row naming an
    /// unknown identifier resolves to `None`; the binding-completeness parity
    /// test fails on any such drift.
    #[allow(dead_code)] // production caller lands at the family flip (E4 step 5)
    #[allow(clippy::type_complexity)]
    pub(super) fn string_intrinsic_impl_binding(
        impl_fn: &str,
    ) -> Option<fn(&mut Self, &Ir3Module, &JsString, RegRange) -> Result<Value, InterpreterError>>
    {
        Some(match impl_fn {
            "string_char_at_impl" => Self::string_char_at_impl,
            "string_char_code_at_impl" => Self::string_char_code_at_impl,
            "string_at_impl" => Self::string_at_impl,
            "string_to_upper_case_impl" => {
                |core, _, value, args| core.string_to_upper_case_impl(value, args)
            }
            "string_to_lower_case_impl" => {
                |core, _, value, args| core.string_to_lower_case_impl(value, args)
            }
            "string_trim_impl" => |core, _, value, args| core.string_trim_impl(value, args),
            "string_trim_start_impl" => {
                |core, _, value, args| core.string_trim_start_impl(value, args)
            }
            "string_trim_end_impl" => |core, _, value, args| core.string_trim_end_impl(value, args),
            "string_replace_all_impl" => {
                |core, _, value, args| core.string_replace_all_impl(value, args)
            }
            "string_code_point_at_impl" => Self::string_code_point_at_impl,
            "string_locale_compare_impl" => {
                |core, module, value, args| core.string_locale_compare_impl(module, value, args)
            }
            "string_normalize_impl" => Self::string_normalize_impl,
            "string_split_impl" => Self::string_split_impl,
            "string_includes_impl" => Self::string_includes_impl,
            "string_starts_with_impl" => Self::string_starts_with_impl,
            "string_ends_with_impl" => Self::string_ends_with_impl,
            "string_index_of_impl" => Self::string_index_of_impl,
            "string_last_index_of_impl" => Self::string_last_index_of_impl,
            "string_slice_impl" => {
                |core, module, text, args| core.string_slice_impl(Some(module), text, args)
            }
            "string_substring_impl" => Self::string_substring_impl,
            "string_replace_impl" => |core, _, value, args| core.string_replace_impl(value, args),
            "string_match_impl" => Self::string_match_impl,
            "string_search_impl" => Self::string_search_impl,
            "string_repeat_impl" => Self::string_repeat_impl,
            "string_pad_start_impl" => Self::string_pad_start_impl,
            "string_pad_end_impl" => Self::string_pad_end_impl,
            _ => return None,
        })
    }

    /// Table-driven dispatch for `String.prototype.<method_key>` (E4.T3).
    ///
    /// Returns `None` when the method is not a generated-dispatch row of the
    /// String family (unknown name, manual escape-hatch row, or glue
    /// failure), in which case the caller falls back to the legacy seam.
    /// Receiver coercion is applied per the row's declared [`ThisCoercion`],
    /// so the coercion policy is table data rather than per-site code. The
    /// row's declared arity is documentation, not an enforcement gate: JS
    /// tolerates missing/extra arguments and the legacy arms behave that way.
    #[allow(dead_code)] // production caller lands at the family flip (E4 step 5)
    pub(super) fn dispatch_string_intrinsic(
        &mut self,
        module: &Ir3Module,
        method_key: &str,
        receiver: Value,
        args: RegRange,
    ) -> Option<Result<Value, InterpreterError>> {
        let glue = Self::string_family_glue()?;
        let full_name = format!("String.prototype.{method_key}");
        let row = glue.registry.get(full_name.as_str())?;
        let impl_fn = match &row.impl_binding {
            ImplBinding::Generated { impl_fn } => Self::string_intrinsic_impl_binding(impl_fn)?,
            // Manual escape-hatch rows keep their documented legacy site.
            ImplBinding::Manual { .. } => return None,
        };
        let coerced = match row.this_coercion {
            // Keep exact UTF-16 units and the observable conversion of
            // object receivers identical in table and legacy dispatch.
            ThisCoercion::ToString => match self.string_pattern_this(module, &receiver) {
                Ok(value) => value,
                Err(error) => return Some(Err(error)),
            },
            // String-family rows declare ToString; any other coercion is not
            // generated by this seam.
            _ => return None,
        };
        Some(impl_fn(self, module, &coerced, args))
    }

    /// Uniform per-row IFC result-label policy evaluator (E4.T4, `bd-fqlfw.4.4`).
    ///
    /// Evaluates a row's DECLARED [`IfcPropagation`] policy into the result
    /// label for one intrinsic dispatch. The table row is the single source of
    /// propagation truth, replacing hand-wired per-site joins — the omission
    /// pattern behind the bd-0zybl under-tainting class (GetProperty wrote dst
    /// via `write_reg` with no label join, laundering a Secret object's field
    /// to Public). Label conventions follow the dominant register contract
    /// (BinaryOp / UnaryOp / HostCall): the result label is a pure function of
    /// the dispatch inputs, since the dispatch fully overwrites dst's value.
    ///
    /// Returns `Ok(None)` for [`IfcPropagation::Custom`] policies: those name
    /// a hand-written propagation fn owned by the row's documented manual
    /// site; generated glue must not guess at irregular flows (e.g. callback
    /// lanes whose result label depends on the callback's return — bd-ooaka).
    #[allow(dead_code)] // production caller lands at the family flip (E4 step 5)
    pub(super) fn intrinsic_result_label(
        &self,
        policy: &IfcPropagation,
        receiver_label: &Label,
        args: RegRange,
    ) -> Result<Option<Label>, InterpreterError> {
        Ok(Some(match policy {
            IfcPropagation::PropagateReceiverLabel => receiver_label.clone(),
            IfcPropagation::JoinReceiverAndArgs => {
                receiver_label.join(&self.join_arg_range_label(args)?)
            }
            IfcPropagation::JoinArgs => self.join_arg_range_label(args)?,
            IfcPropagation::Constant(class) => class.to_label(),
            IfcPropagation::Custom(_) => return Ok(None),
        }))
    }

    /// Register-shaped table dispatch with uniform IFC propagation (E4.T4,
    /// `bd-fqlfw.4.4`).
    ///
    /// Mirrors the production `CallMethod` register shape: reads the receiver
    /// from `receiver_reg`, dispatches `String.prototype.<method_key>` through
    /// the generated glue ([`Self::dispatch_string_intrinsic`]), and on
    /// success writes the result value to `dst` AND sets `dst`'s IFC label per
    /// the row's declared [`IfcPropagation`] policy. This is the seam the
    /// family flip (migration-plan step 5) routes the production arm through.
    /// The legacy seam performs no label propagation for these methods — a
    /// `secret.toUpperCase()` result kept dst's stale label — which is exactly
    /// the hand-wiring-omission class the per-row policy retires.
    ///
    /// Returns `None` when the method is not a generated-dispatch row of the
    /// String family (caller falls back to the legacy seam, unchanged). On an
    /// `Err` dispatch outcome neither dst's value nor its label is touched,
    /// matching the legacy arms (the error propagates before `write_reg`).
    #[allow(dead_code)] // production caller lands at the family flip (E4 step 5)
    pub(super) fn dispatch_string_intrinsic_to_reg(
        &mut self,
        module: &Ir3Module,
        method_key: &str,
        receiver_reg: u32,
        args: RegRange,
        dst: u32,
    ) -> Option<Result<(), InterpreterError>> {
        let glue = Self::string_family_glue()?;
        let full_name = format!("String.prototype.{method_key}");
        let row = glue.registry.get(full_name.as_str())?;
        let receiver = match self.read_reg(receiver_reg) {
            Ok(value) => value,
            Err(error) => return Some(Err(error)),
        };
        // Capture the receiver's label before dispatch: the impl may allocate
        // (e.g. `split`), and the policy must see the pre-dispatch state.
        let receiver_label = match self.get_register_label(receiver_reg) {
            Ok(label) => label.clone(),
            Err(error) => return Some(Err(error)),
        };
        let value = match self.dispatch_string_intrinsic(module, method_key, receiver, args)? {
            Ok(value) => value,
            Err(error) => return Some(Err(error)),
        };
        let label = match self.intrinsic_result_label(&row.ifc, &receiver_label, args) {
            Ok(label) => label,
            Err(error) => return Some(Err(error)),
        };
        let write_result = match label {
            Some(label) => self.write_reg_with_label(dst, value, label),
            None => self.write_reg(dst, value),
        };
        if let Err(error) = write_result {
            return Some(Err(error));
        }
        Some(Ok(()))
    }

    // ---- String.prototype semantic impl fns (single source of truth) ----
    // Signature contract (required by the fn-pointer binding above):
    //   fn(&mut Self, this_str: &JsString, args: RegRange) -> Result<Value, InterpreterError>
    // `this_str` is the already-coerced receiver (ToString applied by the
    // dispatching seam, legacy or generated).

    pub(super) fn string_char_at_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let index = self.builtin_number_arg(module, args, 0)?;
        Self::string_prototype_char_at_value(Value::Str(this_str.clone()), index)
    }

    pub(super) fn string_char_code_at_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let index = self.builtin_number_arg(module, args, 0)?;
        Self::string_prototype_char_code_at_value(Value::Str(this_str.clone()), index)
    }

    pub(super) fn string_at_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let index = self.builtin_number_arg(module, args, 0)?;
        Self::string_prototype_at_value(Value::Str(this_str.clone()), index)
    }

    pub(super) fn string_to_upper_case_impl(
        &mut self,
        this_str: &JsString,
        _args: RegRange,
    ) -> Result<Value, InterpreterError> {
        this_str
            .try_map_unicode_spans(|text| Ok(text.to_uppercase()))
            .map(Value::Str)
    }

    pub(super) fn string_to_lower_case_impl(
        &mut self,
        this_str: &JsString,
        _args: RegRange,
    ) -> Result<Value, InterpreterError> {
        this_str
            .try_map_unicode_spans(|text| Ok(text.to_lowercase()))
            .map(Value::Str)
    }

    /// TrimString (ES2020 21.1.3.29.1): drop leading and/or trailing
    /// WhiteSpace and LineTerminator code units. Rust's `str::trim` kept
    /// U+FEFF and dropped U+0085, and its UTF-8 projection replaced a lone
    /// surrogate; the code units of such a string are trimmed exactly.
    pub(super) fn js_trim_string(text: &JsString, start: bool, end: bool) -> JsString {
        let is_space = primitive_conversion::is_js_whitespace;
        if let Some(text) = text.as_str() {
            return JsString::from(match (start, end) {
                (true, true) => text.trim_matches(is_space),
                (true, false) => text.trim_start_matches(is_space),
                _ => text.trim_end_matches(is_space),
            });
        }
        let units = text.code_units_vec();
        let unit_is_space = |unit: u16| char::from_u32(u32::from(unit)).is_some_and(is_space);
        let mut from = 0;
        let mut to = units.len();
        while start && from < to && unit_is_space(units[from]) {
            from += 1;
        }
        while end && to > from && unit_is_space(units[to - 1]) {
            to -= 1;
        }
        JsString::from_code_units(&units[from..to])
    }

    pub(super) fn string_trim_impl(
        &mut self,
        this_str: &JsString,
        _args: RegRange,
    ) -> Result<Value, InterpreterError> {
        Ok(Value::Str(Self::js_trim_string(this_str, true, true)))
    }

    pub(super) fn string_trim_start_impl(
        &mut self,
        this_str: &JsString,
        _args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2019 21.1.3.27: trim leading whitespace only.
        Ok(Value::Str(Self::js_trim_string(this_str, true, false)))
    }

    pub(super) fn string_trim_end_impl(
        &mut self,
        this_str: &JsString,
        _args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2019 21.1.3.26: trim trailing whitespace only.
        Ok(Value::Str(Self::js_trim_string(this_str, false, true)))
    }

    /// Intrinsic-table binding (fixed signature, no module); see
    /// [`Self::string_replace_all_method`].
    pub(super) fn string_replace_all_impl(
        &mut self,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.string_replace_all_with_module(None, this_str, args)
    }

    pub(super) fn string_replace_all_method(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.string_replace_all_with_module(Some(module), this_str, args)
    }

    /// ES2021 22.1.3.19 String.prototype.replaceAll: every occurrence of a
    /// string or global RegExp search value; a non-global RegExp is a
    /// TypeError.
    pub(super) fn string_replace_all_with_module(
        &mut self,
        module: Option<&Ir3Module>,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (search, replacement) = self.string_replace_args(module, args)?;
        if self
            .regexp_source_flags_from_value(&search)
            .is_some_and(|(_, flags)| !flags.contains('g'))
        {
            return Err(InterpreterError::TypeError {
                expected: "global RegExp for String.prototype.replaceAll".to_string(),
                got: "non-global RegExp".to_string(),
            });
        }
        let label = self.join_arg_range_label(args)?;
        self.string_replace_js(module, this_str, &search, &replacement, true, label)
    }

    pub(super) fn string_code_point_at_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2015 21.1.3.3 CodePointAt: UTF-16 code-unit indexed, consistent
        // with charAt/charCodeAt/at. A valid high+low pair combines into its
        // supplementary code point, an unpaired surrogate yields its own
        // unit value, and out-of-range / negative => `undefined`.
        // (bd-rdnhc; previously Unicode-scalar indexed.)
        let index = match self.builtin_number_arg(module, args, 0)? {
            Some(arg) => Self::value_as_integer(&arg),
            None => 0,
        };
        if index < 0 {
            return Ok(Value::Undefined);
        }
        Ok(match this_str.code_point_at(index as usize) {
            Some(code_point) => Value::Int(i64::from(code_point)),
            None => Value::Undefined,
        })
    }

    pub(super) fn string_locale_compare_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let that_string = self.arg_or_undefined(args, 0)?;
        let that_string = self.text_of(Some(module), that_string)?.to_string();
        let options = self.builtin_arg(args, 2)?.unwrap_or(Value::Undefined);
        let options = self.collation_options(&options)?;
        let ordering =
            collation::locale_compare(this_str.as_utf8_projection(), &that_string, &options);
        Ok(Value::Int(ordering as i64))
    }

    /// The `sensitivity`, `numeric` and `ignorePunctuation` options of
    /// localeCompare (ECMA-402 Intl.Collator); an unknown sensitivity is a
    /// RangeError, as in Node. The locale argument does not change the
    /// order (collation.rs uses the root order).
    pub(super) fn collation_options(
        &mut self,
        options: &Value,
    ) -> Result<collation::CollationOptions, InterpreterError> {
        let mut parsed = collation::CollationOptions::default();
        let Value::Object(options_id) = options else {
            return Ok(parsed);
        };
        let options_id = *options_id;
        let mut read = |key: &str| {
            self.proxy_aware_get_property(None, options_id, key, Value::Object(options_id), 0)
        };
        let sensitivity = read("sensitivity")?;
        let numeric = read("numeric")?;
        let ignore_punctuation = read("ignorePunctuation")?;
        parsed.sensitivity = match &sensitivity {
            Value::Undefined => collation::Sensitivity::Variant,
            Value::Str(text) => match text.as_str() {
                Some("base") => collation::Sensitivity::Base,
                Some("accent") => collation::Sensitivity::Accent,
                Some("case") => collation::Sensitivity::Case,
                Some("variant") => collation::Sensitivity::Variant,
                _ => {
                    return Err(InterpreterError::RangeError {
                        message: format!(
                            "Value {text} out of range for Intl.Collator options property sensitivity"
                        ),
                    });
                }
            },
            other => {
                return Err(InterpreterError::RangeError {
                    message: format!(
                        "Value {} out of range for Intl.Collator options property sensitivity",
                        other.type_name()
                    ),
                });
            }
        };
        parsed.numeric = numeric.is_truthy();
        parsed.ignore_punctuation = ignore_punctuation.is_truthy();
        Ok(parsed)
    }

    pub(super) fn string_normalize_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let form = match self.builtin_string_arg(module, args, 0)? {
            Some(Value::Undefined) | None => "NFC".to_string(),
            Some(value) => self.value_to_string(&value),
        };
        let normalized = this_str
            .try_map_unicode_spans(|text| normalize_unicode_string(text, &form))
            .map_err(|message| InterpreterError::RangeError { message })?;
        Ok(Value::Str(normalized))
    }

    /// ToUint32 of a split `limit`; `undefined` means no limit.
    pub(super) fn split_limit(limit: Value) -> usize {
        match limit {
            Value::Undefined => usize::MAX,
            other => {
                let number = Self::coerce_to_float(&other).unwrap_or(f64::NAN);
                if number.is_finite() {
                    usize::try_from(number.trunc().rem_euclid(4_294_967_296.0) as u64)
                        .unwrap_or(usize::MAX)
                } else {
                    0
                }
            }
        }
    }

    /// ES2020 21.2.5.13 RegExp.prototype[@@split]: the pieces between matches,
    /// with each match's capture groups spliced in. An empty match never
    /// splits at either end of the input or directly after a previous match.
    pub(super) fn regexp_split_pieces(
        &mut self,
        subject: &JsString,
        source: &str,
        flags: &str,
    ) -> Result<Vec<Value>, InterpreterError> {
        let regex = self.compile_regexp_pattern(source, flags)?;
        let prepared =
            self.prepare_regexp_input(subject, flags.contains('u') || flags.contains('v'))?;
        let input = prepared.as_bytes();
        let mut pieces = Vec::new();
        if input.is_empty() {
            if !regex.is_match("")? {
                pieces.push(Value::str(""));
            }
            return Ok(pieces);
        }
        let mut last = 0usize;
        let mut budget = self.regexp_retention_budget();
        // @@split runs its own sticky splitter: the caller's flag is moot.
        let matches = self.regexp_all_captures(
            &regex,
            subject,
            &prepared,
            CaptureRetention::AllGroups,
            &mut budget,
            false,
        )?;
        if let Some(spans) = matches.last() {
            self.record_legacy_regexp_input_match(subject, &prepared, spans);
        }
        for spans in matches {
            let Some((start, end)) = spans[0] else {
                continue;
            };
            if start == end && (start == 0 || start >= input.len() || start == last) {
                continue;
            }
            // Group pieces can overlap (`(?=(.*))`), so their text is
            // charged too: it is not bounded by the input length.
            let piece_bytes = spans[1..]
                .iter()
                .flatten()
                .fold(start - last, |total, (from, to)| {
                    total.saturating_add(to - from)
                })
                .saturating_add(spans.len().saturating_mul(std::mem::size_of::<Value>()));
            self.regexp_charge_retained(&mut budget, piece_bytes)?;
            pieces.push(Value::Str(
                self.decode_regexp_span(subject, &prepared, last, start)?,
            ));
            for group in &spans[1..] {
                pieces.push(match group {
                    Some((from, to)) => {
                        Value::Str(self.decode_regexp_span(subject, &prepared, *from, *to)?)
                    }
                    None => Value::Undefined,
                });
            }
            last = end;
        }
        pieces.push(Value::Str(self.decode_regexp_span(
            subject,
            &prepared,
            last,
            input.len(),
        )?));
        Ok(pieces)
    }

    fn string_split_emit_piece(
        &mut self,
        result: ObjectId,
        index: usize,
        output: &mut StringOutputBuffer,
    ) -> Result<(), InterpreterError> {
        self.json_charge_work()?;
        let piece = output.finish(self)?;
        self.set_object_property(result, index.to_string(), Value::Str(piece))?;
        // Keep the assembly lease live until the heap owns the piece.
        std::mem::take(output).release(self);
        Ok(())
    }

    /// Split literal strings without materializing the subject or retaining
    /// discarded result pieces. Pending KMP matches stay in the admitted
    /// needle; only confirmed content enters the current output buffer.
    pub(super) fn string_split_literal(
        &mut self,
        subject: &JsString,
        separator: &JsString,
        limit: usize,
    ) -> Result<Value, InterpreterError> {
        self.json_charge_work()?;
        if limit == 0 {
            return Ok(Value::Object(self.alloc_array_from_values(&[])?));
        }
        let needle_len = separator.utf16_len();
        if needle_len > subject.utf16_len() {
            return Ok(Value::Object(
                self.alloc_array_from_values(&[Value::Str(subject.clone())])?,
            ));
        }

        let mut input = StringSplitUnits::new(subject);
        let mut pattern = StringSplitUnits::new(separator);
        let mut needle = Vec::new();
        let mut failure: Vec<usize> = Vec::new();
        let mut charged = 0;
        let mut output = StringOutputBuffer::default();
        let outcome = (|| {
            let result = self.alloc_array_with_prototype(None)?;
            let mut count = 0usize;
            if needle_len == 0 {
                while count < limit {
                    let Some(unit) = input.next(self)? else {
                        break;
                    };
                    output.push_units(self, std::iter::once(unit))?;
                    self.string_split_emit_piece(result, count, &mut output)?;
                    count += 1;
                }
            } else {
                while let Some(unit) = pattern.next(self)? {
                    let required = needle.len().checked_add(1).ok_or_else(|| {
                        self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                    })?;
                    StringOutputBuffer::grow_vec(
                        self,
                        &mut needle,
                        required,
                        needle_len,
                        &mut charged,
                    )?;
                    StringOutputBuffer::grow_vec(
                        self,
                        &mut failure,
                        required,
                        needle_len,
                        &mut charged,
                    )?;
                    let mut matched = failure.last().copied().unwrap_or(0);
                    while matched > 0 && needle[matched] != unit {
                        self.json_charge_work()?;
                        matched = failure[matched - 1];
                    }
                    if !needle.is_empty() && needle[matched] == unit {
                        matched += 1;
                    }
                    needle.push(unit);
                    failure.push(matched);
                }

                let mut matched = 0usize;
                while let Some(unit) = input.next(self)? {
                    while matched > 0 && needle[matched] != unit {
                        self.json_charge_work()?;
                        let fallback = failure[matched - 1];
                        output.push_units(self, needle[..matched - fallback].iter().copied())?;
                        matched = fallback;
                    }
                    if needle[matched] == unit {
                        matched += 1;
                        if matched == needle_len {
                            self.string_split_emit_piece(result, count, &mut output)?;
                            count += 1;
                            matched = 0;
                            if count == limit {
                                break;
                            }
                        }
                    } else {
                        output.push_units(self, std::iter::once(unit))?;
                    }
                }
                if count < limit {
                    output.push_units(self, needle[..matched].iter().copied())?;
                    self.string_split_emit_piece(result, count, &mut output)?;
                    count += 1;
                }
            }
            self.set_object_property(
                result,
                "length".to_string(),
                Value::Int(i64::try_from(count).unwrap_or(i64::MAX)),
            )?;
            Ok(Value::Object(result))
        })();
        drop(needle);
        drop(failure);
        self.json_release_temporary(charged);
        input.release(self);
        pattern.release(self);
        output.release(self);
        outcome
    }

    pub(super) fn string_split_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.19: split into an array of substrings. An
        // `undefined` separator yields the whole string as one element; an
        // empty separator splits per UTF-16 code unit (surrogate pairs
        // split into their halves, matching donor runtimes); a non-empty
        // separator matches exact code units, so lone-surrogate content in
        // either operand survives losslessly (bd-3kvat; previously
        // per-scalar over the lossy projection). A RegExp separator splits
        // on its matches with capture groups spliced in, and `limit` caps
        // the element count (bd-9vouw.40).
        let limit = Self::split_limit(
            self.builtin_number_arg(module, args, 1)?
                .unwrap_or(Value::Undefined),
        );
        let separator_value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let regexp = self.regexp_source_flags_from_value(&separator_value);
        let separator_value = if regexp.is_none() && !matches!(separator_value, Value::Undefined) {
            self.builtin_string_arg(module, args, 0)?
                .unwrap_or(Value::Undefined)
        } else {
            separator_value
        };
        if limit == 0 {
            return Ok(Value::Object(self.alloc_array_from_values(&[])?));
        }
        if let Some((source, flags)) = regexp {
            let mut pieces = self.regexp_split_pieces(this_str, &source, &flags)?;
            pieces.truncate(limit);
            return Ok(Value::Object(self.alloc_array_from_values(&pieces)?));
        }
        match separator_value {
            Value::Undefined => {
                Ok(Value::Object(self.alloc_array_from_values(&[
                    Value::Str(this_str.clone()),
                ])?))
            }
            separator_value => {
                let separator = match separator_value {
                    Value::Str(s) => s,
                    other => JsString::from(self.value_to_string(&other)),
                };
                self.string_split_literal(this_str, &separator, limit)
            }
        }
    }

    pub(super) fn string_includes_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.7: substring containment from an optional start
        // position (bd-9a8cz.1). Positions are UTF-16 code-unit offsets and
        // the search runs over exact code units, so lone surrogates match
        // exactly and a position inside a surrogate pair is a legal offset
        // (bd-rdnhc; previously scalar-indexed over the projection).
        let search = self.builtin_search_js_string(module, args, 0)?;
        let unit_len = this_str.utf16_len();
        let from = match self.builtin_number_arg(module, args, 1)? {
            Some(arg) => Self::value_as_integer(&arg).clamp(0, unit_len as i64) as usize,
            None => 0,
        };
        Ok(Value::Bool(
            this_str.utf16_index_of(&search, from).is_some(),
        ))
    }

    pub(super) fn string_starts_with_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.20: prefix test at an optional position, over exact
        // UTF-16 code units (bd-9a8cz.1, bd-rdnhc). Only the needle-long
        // slice at `from` is built, not the receiver's units (bd-9vouw.467);
        // canonical JsStrings are equal exactly when their units are.
        let search = self.builtin_search_js_string(module, args, 0)?;
        let len = this_str.utf16_len();
        let from = match self.builtin_number_arg(module, args, 1)? {
            Some(arg) => Self::value_as_integer(&arg).clamp(0, len as i64) as usize,
            None => 0,
        };
        let end = from + search.utf16_len();
        Ok(Value::Bool(
            end <= len && this_str.utf16_slice(from, end) == search,
        ))
    }

    pub(super) fn string_ends_with_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.6: suffix test against the prefix of code-unit
        // length `endPosition` (default = full length) (bd-9a8cz.1,
        // bd-rdnhc). Only the needle-long slice before `end` is built
        // (bd-9vouw.467).
        let search = self.builtin_search_js_string(module, args, 0)?;
        let len = this_str.utf16_len();
        let end = match self.builtin_number_arg(module, args, 1)? {
            Some(Value::Undefined) | None => len,
            Some(arg) => Self::value_as_integer(&arg).clamp(0, len as i64) as usize,
        };
        Ok(Value::Bool(
            end.checked_sub(search.utf16_len())
                .is_some_and(|start| this_str.utf16_slice(start, end) == search),
        ))
    }

    pub(super) fn string_index_of_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.8: first UTF-16 code-unit index of `search` at/after
        // an optional start position, else -1 (bd-9a8cz.1, bd-rdnhc; the
        // returned index now composes with the code-unit-indexed
        // charAt/charCodeAt/at rather than scalar offsets).
        let search = self.builtin_search_js_string(module, args, 0)?;
        let unit_len = this_str.utf16_len();
        let from = match self.builtin_number_arg(module, args, 1)? {
            Some(arg) => Self::value_as_integer(&arg).clamp(0, unit_len as i64) as usize,
            None => 0,
        };
        Ok(Value::Int(
            this_str
                .utf16_index_of(&search, from)
                .map_or(-1, |index| index as i64),
        ))
    }

    pub(super) fn string_last_index_of_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.9: highest UTF-16 code-unit start index of `search`
        // at/before an optional position (default = end of string), else -1
        // (bd-9a8cz.1, bd-rdnhc).
        let search = self.builtin_search_js_string(module, args, 0)?;
        let unit_len = this_str.utf16_len();
        let from = match self.builtin_number_arg(module, args, 1)? {
            Some(Value::Undefined) | None => unit_len,
            // A NaN position (`'x'.lastIndexOf('x', 'a')`) searches from the end.
            Some(arg) if Self::coerce_to_float(&arg).is_none_or(f64::is_nan) => unit_len,
            Some(arg) => Self::value_as_integer(&arg).clamp(0, unit_len as i64) as usize,
        };
        Ok(Value::Int(
            this_str
                .utf16_last_index_of(&search, from)
                .map_or(-1, |index| index as i64),
        ))
    }

    pub(super) fn string_slice_impl(
        &mut self,
        module: Option<&Ir3Module>,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.18: negative indices count from the end; an
        // empty/inverted range yields "". Indices are UTF-16 code-unit
        // offsets over exact units, composing with the unit-indexed search
        // family; a boundary inside a surrogate pair yields the lone half
        // losslessly (bd-9a8cz.1, bd-3kvat; previously scalar-indexed).
        let len = this_str.utf16_len() as i64;
        let normalize = |n: i64| -> i64 {
            if n < 0 {
                len.saturating_add(n).max(0)
            } else {
                n.min(len)
            }
        };
        let start = match self.builtin_number_arg_in(module, args, 0)? {
            Some(Value::Undefined) | None => 0,
            Some(arg) => normalize(Self::value_as_integer(&arg)),
        };
        let end = match self.builtin_number_arg_in(module, args, 1)? {
            Some(Value::Undefined) | None => len,
            Some(arg) => normalize(Self::value_as_integer(&arg)),
        };
        if start >= end {
            return Ok(Value::str(String::new()));
        }
        Ok(Value::Str(
            this_str.utf16_slice(start as usize, end as usize),
        ))
    }

    pub(super) fn string_substring_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.21: clamp both indices to [0, len], then swap so
        // start <= end. Indices are UTF-16 code-unit offsets over exact
        // units; split-pair boundaries are lossless (bd-9a8cz.1, bd-3kvat;
        // previously scalar-indexed).
        let len = this_str.utf16_len() as i64;
        let clamp_idx = |n: i64| -> i64 { n.clamp(0, len) };
        let start = match self.builtin_number_arg(module, args, 0)? {
            Some(Value::Undefined) | None => 0,
            Some(arg) => clamp_idx(Self::value_as_integer(&arg)),
        };
        let end = match self.builtin_number_arg(module, args, 1)? {
            Some(Value::Undefined) | None => len,
            Some(arg) => clamp_idx(Self::value_as_integer(&arg)),
        };
        let (lo, hi) = if start <= end {
            (start, end)
        } else {
            (end, start)
        };
        Ok(Value::Str(this_str.utf16_slice(lo as usize, hi as usize)))
    }

    pub(super) fn string_substr_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 Annex B B.2.3.1 (String.prototype.substr): `substr(start, length)`.
        // `start` is coerced via ToIntegerOrInfinity; a negative start counts from
        // the end (`max(size + start, 0)`), a non-negative one clamps to `size`.
        // An omitted `length` takes the rest of the string; the result length is
        // `max(min(length, size - start), 0)`, so a non-positive length yields "".
        // This is deliberately NOT `substring`, which clamps both args to [0, len]
        // and swaps them. `size` and both offsets are UTF-16 code-unit counts
        // over exact units (bd-fqlfw.2.11.2, bd-3kvat; previously scalar).
        let size = this_str.utf16_len() as i64;
        let int_start = match self.builtin_number_arg(module, args, 0)? {
            Some(Value::Undefined) | None => 0,
            Some(arg) => Self::value_as_integer(&arg),
        };
        let int_length = match self.builtin_number_arg(module, args, 1)? {
            Some(Value::Undefined) | None => size,
            Some(arg) => Self::value_as_integer(&arg),
        };
        let start = if int_start < 0 {
            size.saturating_add(int_start).max(0)
        } else {
            int_start.min(size)
        };
        let result_length = int_length.min(size - start).max(0);
        if result_length == 0 {
            return Ok(Value::str(String::new()));
        }
        let end = start + result_length;
        Ok(Value::Str(
            this_str.utf16_slice(start as usize, end as usize),
        ))
    }

    /// Intrinsic-table binding (fixed signature, no module): a callable
    /// replacer needs a module and is only reachable through
    /// [`Self::string_replace_method`].
    pub(super) fn string_replace_impl(
        &mut self,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.string_replace_with_module(None, this_str, args)
    }

    pub(super) fn string_replace_method(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        self.string_replace_with_module(Some(module), this_str, args)
    }

    /// The search and replacement arguments of replace and replaceAll. With
    /// a module (the guest call path) an object search value that is not a
    /// RegExp is ToString'd, then a replacement that is not callable;
    /// without one (the module-less intrinsic binding) they pass through.
    pub(super) fn string_replace_args(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<(Value, Value), InterpreterError> {
        let search = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let replacement = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let Some(module) = module else {
            return Ok((search, replacement));
        };
        let search =
            if search.is_object_like() && self.regexp_source_flags_from_value(&search).is_none() {
                self.builtin_string_arg(module, args, 0)?
                    .unwrap_or(Value::Undefined)
            } else {
                search
            };
        let replacement = if replacement.is_object_like() && !replacement.is_callable() {
            self.builtin_string_arg(module, args, 1)?
                .unwrap_or(Value::Undefined)
        } else {
            replacement
        };
        Ok((search, replacement))
    }

    pub(super) fn string_replace_with_module(
        &mut self,
        module: Option<&Ir3Module>,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let (search, replacement) = self.string_replace_args(module, args)?;
        let label = self.join_arg_range_label(args)?;
        self.string_replace_js(module, this_str, &search, &replacement, false, label)
    }

    pub(super) fn string_match_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let label = self.join_arg_range_label(args)?;
        let pattern = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::Match.id());
        if let Value::Object(pattern_id) = pattern
            && self.regexp_is_pristine(&pattern)
            && self.regexp_uses_builtin_symbol_method(pattern_id, &key)
        {
            if label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(label))?;
            }
            return self.string_match_value(this_str, &pattern);
        }
        self.string_created_regexp_symbol_call(
            module,
            this_str.clone(),
            pattern,
            WellKnownSymbol::Match,
            &label,
        )
    }

    pub(super) fn string_search_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let label = self.join_arg_range_label(args)?;
        let pattern = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::Search.id());
        if let Value::Object(pattern_id) = pattern
            && self.regexp_is_pristine(&pattern)
            && self.regexp_uses_builtin_symbol_method(pattern_id, &key)
        {
            if label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(label))?;
            }
            return self.string_search_value(this_str, &pattern);
        }
        self.string_created_regexp_symbol_call(
            module,
            this_str.clone(),
            pattern,
            WellKnownSymbol::Search,
            &label,
        )
    }

    pub(super) fn string_repeat_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.16 step 4: `ToIntegerOrInfinity(count)`; a count that is
        // negative (or +Infinity) throws RangeError, while a NaN count coerces to
        // 0 (-> ""). An oversize result also fails closed with RangeError, matching
        // the stdlib path (`stdlib::exec_string_method`) and V8's "Invalid string
        // length". (bd-9a8cz.1, bd-8tsdh) This path previously clamped a negative
        // count to 0 (returning "") and reported the size guard as a TypeError,
        // both of which diverged from the spec and from the stdlib path.
        let count = self.builtin_number_arg(module, args, 0)?;
        // +Infinity is a RangeError even for the empty string, whose
        // repetition the length guard below lets through ("".repeat(Infinity)
        // returned "").
        let infinite = match &count {
            Some(Value::Float(number)) => number.inner() == f64::INFINITY,
            Some(Value::Str(text)) => primitive_conversion::string_number(text) == f64::INFINITY,
            _ => false,
        };
        if infinite {
            return Err(InterpreterError::RangeError {
                message: "Invalid count value: Infinity".to_string(),
            });
        }
        let count_int = count.as_ref().map_or(0, Self::value_as_integer);
        if count_int < 0 {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Invalid count value: {}",
                    self.value_to_string(&count.unwrap_or(Value::Undefined))
                ),
            });
        }
        let count = usize::try_from(count_int).unwrap_or(usize::MAX);
        if count == 0 || this_str.is_empty() {
            return Ok(Value::Str(JsString::empty()));
        }
        let mut result_len = this_str.len().saturating_mul(count);
        if !this_str.is_well_formed()
            && this_str
                .code_unit_at(0)
                .is_some_and(|unit| (0xdc00..=0xdfff).contains(&unit))
            && this_str
                .code_unit_at(this_str.utf16_len() - 1)
                .is_some_and(|unit| (0xd800..=0xdbff).contains(&unit))
        {
            // Preserve exact units; each repeated high/low boundary heals.
            // Subtract before multiplying so saturation cannot undercount.
            result_len = (this_str.len() - 2).saturating_mul(count).saturating_add(2);
        }
        if result_len > error_text::MAX_JS_STRING_LENGTH {
            return Err(InterpreterError::RangeError {
                message: "Invalid string length".to_string(),
            });
        }
        self.check_string_limit(result_len)?;
        if count == 1 {
            return Ok(Value::Str(this_str.clone()));
        }
        let mut output = StringOutputBuffer::default();
        let outcome = (|| {
            output.push_repeated(self, this_str, count)?;
            output.finish(self).map(Value::Str)
        })();
        output.release(self);
        outcome
    }

    pub(super) fn string_pad_start_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.14: left-pad to `targetLength` (UTF-16 code-unit
        // count) with `padString` (default " "). (bd-9a8cz.1, bd-3kvat)
        Ok(Value::Str(
            self.string_pad_value(module, this_str, args, true)?,
        ))
    }

    pub(super) fn string_pad_end_impl(
        &mut self,
        module: &Ir3Module,
        this_str: &JsString,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // ES2020 21.1.3.13: right-pad to `targetLength` (UTF-16 code-unit
        // count) with `padString` (default " "). (bd-9a8cz.1, bd-3kvat)
        Ok(Value::Str(
            self.string_pad_value(module, this_str, args, false)?,
        ))
    }

    pub(super) fn string_property_value(receiver: &JsString, key: &str) -> Value {
        Self::string_own_property_value(receiver, key)
            .or_else(|| Self::string_prototype_method(key))
            .unwrap_or(Value::Undefined)
    }

    /// `String.prototype` methods; receiver-independent (the receiver is
    /// supplied at call time).
    pub(super) fn string_prototype_method(key: &str) -> Option<Value> {
        let method = match key {
            "charAt" => Value::BuiltinFunction(BuiltinFunction::string_char_at()),
            "charCodeAt" => Value::BuiltinFunction(BuiltinFunction::string_char_code_at()),
            "at" => Value::BuiltinFunction(BuiltinFunction::string_at()),
            // Locale-sensitive case mapping uses the root locale, as Node's
            // default `en-US` does for everything but a few special casings.
            "toUpperCase" => Value::BuiltinFunction(BuiltinFunction::string_to_upper_case()),
            "toLowerCase" => Value::BuiltinFunction(BuiltinFunction::string_to_lower_case()),
            "toLocaleUpperCase" | "toLocaleLowerCase" => {
                let kind = if key == "toLocaleUpperCase" {
                    BuiltinFunctionKind::StringToUpperCase
                } else {
                    BuiltinFunctionKind::StringToLowerCase
                };
                Value::BuiltinFunction(BuiltinFunction::string_to_locale_case(kind, key))
            }
            "concat" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StringPrototypeConcat,
            )),
            "trim" => Value::BuiltinFunction(BuiltinFunction::string_trim()),
            // Annex B: trimLeft and trimRight are the same function objects
            // as trimStart and trimEnd, named "trimStart"/"trimEnd".
            "trimStart" | "trimLeft" => {
                Value::BuiltinFunction(BuiltinFunction::string_trim_start())
            }
            "trimEnd" | "trimRight" => Value::BuiltinFunction(BuiltinFunction::string_trim_end()),
            "replaceAll" => Value::BuiltinFunction(BuiltinFunction::string_replace_all()),
            "codePointAt" => Value::BuiltinFunction(BuiltinFunction::string_code_point_at()),
            "localeCompare" => Value::BuiltinFunction(BuiltinFunction::string_locale_compare()),
            "normalize" => Value::BuiltinFunction(BuiltinFunction::string_normalize()),
            "split" => Value::BuiltinFunction(BuiltinFunction::string_split()),
            "includes" => Value::BuiltinFunction(BuiltinFunction::string_includes()),
            "startsWith" => Value::BuiltinFunction(BuiltinFunction::string_starts_with()),
            "endsWith" => Value::BuiltinFunction(BuiltinFunction::string_ends_with()),
            "indexOf" => Value::BuiltinFunction(BuiltinFunction::string_index_of()),
            "lastIndexOf" => Value::BuiltinFunction(BuiltinFunction::string_last_index_of()),
            "slice" => Value::BuiltinFunction(BuiltinFunction::string_slice()),
            "substring" => Value::BuiltinFunction(BuiltinFunction::string_substring()),
            "substr" => Value::BuiltinFunction(BuiltinFunction::string_substr()),
            name if STRING_HTML_METHODS.iter().any(|(html, _, _)| *html == name) => {
                Value::BuiltinFunction(BuiltinFunction {
                    kind: BuiltinFunctionKind::StringHtmlMethod,
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(
                        STRING_HTML_METHODS
                            .iter()
                            .find(|(html, _, _)| *html == name)
                            .map_or("anchor", |(html, _, _)| *html),
                    ),
                    iterator_handle: None,
                    bound_object: None,
                })
            }
            "replace" => Value::BuiltinFunction(BuiltinFunction::string_replace()),
            "match" => Value::BuiltinFunction(BuiltinFunction::string_match()),
            "matchAll" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StringMatchAll,
            )),
            "search" => Value::BuiltinFunction(BuiltinFunction::string_search()),
            "repeat" => Value::BuiltinFunction(BuiltinFunction::string_repeat()),
            "padStart" => Value::BuiltinFunction(BuiltinFunction::string_pad_start()),
            "padEnd" => Value::BuiltinFunction(BuiltinFunction::string_pad_end()),
            "isWellFormed" => Value::BuiltinFunction(BuiltinFunction::string_is_well_formed()),
            "toWellFormed" => Value::BuiltinFunction(BuiltinFunction::string_to_well_formed()),
            "valueOf" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StringValueOf,
            )),
            "toString" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StringToString,
            )),
            _ => return None,
        };
        Some(method)
    }

    pub(super) fn regexp_source_flags_from_value(&self, value: &Value) -> Option<(String, String)> {
        match value {
            Value::Object(object_id) => self.regexp_source_flags_from_object(*object_id),
            _ => None,
        }
    }

    /// `/source/flags` (ES2020 21.2.5.14); an empty pattern renders as
    /// `(?:)` so the result is not a `//` comment (21.2.3.2.4
    /// EscapeRegExpPattern).
    pub(super) fn regexp_display(source: &str, flags: &str) -> String {
        let source = if source.is_empty() { "(?:)" } else { source };
        format!("/{source}/{flags}")
    }

    /// ES2020 21.2.3.2.4 EscapeRegExpPattern, as V8 applies it, so a
    /// RegExp's `source` reads back as a literal body (bd-9vouw.243): an
    /// empty pattern is `(?:)`, a `/` outside a character class is escaped,
    /// and a line terminator (or a backslash before one) becomes its escape
    /// sequence. `new RegExp('a/b').source` was `a/b` and
    /// `String(new RegExp('a/b'))` the unparsable `/a/b/`; Node gives `a\/b`
    /// and `/a\/b/`. The escaped pattern matches what the original did.
    /// No-claim: a `v`-flag class nested inside another ends the class
    /// scan at its first `]`.
    pub(super) fn escape_regexp_pattern(source: String) -> String {
        if source.is_empty() {
            return "(?:)".to_string();
        }
        let line_terminator_escape = |c: char| match c {
            '\n' => Some("\\n"),
            '\r' => Some("\\r"),
            '\u{2028}' => Some("\\u2028"),
            '\u{2029}' => Some("\\u2029"),
            _ => None,
        };
        if !source.contains(|c: char| c == '/' || line_terminator_escape(c).is_some()) {
            return source;
        }
        let mut escaped = String::with_capacity(source.len() + 4);
        let mut in_class = false;
        let mut chars = source.chars();
        while let Some(c) = chars.next() {
            if let Some(escape) = line_terminator_escape(c) {
                escaped.push_str(escape);
                continue;
            }
            match c {
                '\\' => match chars.next() {
                    Some(next) => match line_terminator_escape(next) {
                        Some(escape) => escaped.push_str(escape),
                        None => {
                            escaped.push('\\');
                            escaped.push(next);
                        }
                    },
                    None => escaped.push('\\'),
                },
                '/' if !in_class => escaped.push_str("\\/"),
                '[' => {
                    in_class = true;
                    escaped.push(c);
                }
                ']' => {
                    in_class = false;
                    escaped.push(c);
                }
                _ => escaped.push(c),
            }
        }
        escaped
    }

    /// ES2020 21.2.3.1 RegExp(pattern, flags), for a construction, a call
    /// (`called`: NewTarget undefined) and a literal. IsRegExp runs once (it
    /// reads pattern[@@match]): a called RegExp returns a pattern that
    /// IsRegExp whose `constructor` is RegExp when no flags are given; a
    /// RegExp pattern copies its source, and its flags when none are given;
    /// any other object IsRegExp accepts supplies its `source` and `flags`
    /// properties. ToString then converts both through ToPrimitive, so an
    /// object's toString / valueOf runs (and may throw); they read
    /// "[object Object]".
    pub(super) fn construct_regexp(
        &mut self,
        module: Option<&Ir3Module>,
        pattern_value: Value,
        flags_value: Value,
        called: bool,
    ) -> Result<Value, InterpreterError> {
        let pattern_is_regexp = match module {
            Some(module) => self.is_regexp_observable(module, &pattern_value)?,
            None => false,
        };
        if let (true, true, Value::Undefined, Some(module)) =
            (called, pattern_is_regexp, &flags_value, module)
        {
            let constructor = self.get_v(
                module,
                &pattern_value,
                &RuntimePropertyKey::String(JsString::from("constructor")),
            )?;
            if matches!(&constructor, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::StandardConstructor
                    && Self::standard_constructor_name(builtin).ok() == Some("RegExp"))
            {
                return Ok(pattern_value);
            }
        }
        let regexp_slots = match &pattern_value {
            Value::Object(id) => self.regexp_source_flags_from_object(*id),
            _ => None,
        };
        let (pattern_source, flags_source) = match (regexp_slots, module) {
            (Some((source, flags)), _) => {
                let flags = match flags_value {
                    Value::Undefined => Value::str(flags),
                    other => other,
                };
                (Value::str(source), flags)
            }
            (None, Some(module)) if pattern_is_regexp => {
                let source = self.get_v(
                    module,
                    &pattern_value,
                    &RuntimePropertyKey::String(JsString::from("source")),
                )?;
                let flags = match flags_value {
                    Value::Undefined => self.get_v(
                        module,
                        &pattern_value,
                        &RuntimePropertyKey::String(JsString::from("flags")),
                    )?,
                    other => other,
                };
                (source, flags)
            }
            _ => (pattern_value, flags_value),
        };
        // A literal's pattern and flags are strings already: no ToString.
        let pattern = match pattern_source {
            Value::Undefined => JsString::from(""),
            Value::Str(text) => text,
            other => self.scoped_conversion(|this| this.conversion_to_string(module, other))?,
        };
        let flags = match flags_source {
            Value::Undefined => String::new(),
            Value::Str(text) => text.to_string(),
            other => self
                .scoped_conversion(|this| this.conversion_to_string(module, other))?
                .to_string(),
        };
        let pattern = regexp_syntax::pattern_text(&pattern, &flags);
        // ES2020 21.2.3.2.2 RegExpInitialize: invalid flags or a pattern that
        // does not parse are a SyntaxError here, not at the first match (the
        // literal's early-error rule). A pattern in the compiled cache already
        // ran, so a literal evaluated in a loop is checked once.
        let compiled = self
            .regexp_cache
            .borrow()
            .iter()
            .any(|(cached, cached_flags, _)| *cached == pattern && *cached_flags == flags);
        if !compiled && !regexp_flags_are_valid(&flags) {
            return Err(self.throw_syntax_error(format!(
                "Invalid flags supplied to RegExp constructor '{flags}'"
            )));
        }
        if !compiled && let Some(message) = regexp_literal_early_error(&pattern, &flags) {
            return Err(self.throw_syntax_error(message));
        }
        Ok(Value::Object(self.alloc_regexp_object(pattern, flags)?))
    }

    pub(super) fn regexp_source_flags_from_object(
        &self,
        object_id: ObjectId,
    ) -> Option<(String, String)> {
        let object = self.heap.get(object_id.0 as usize)?;
        if object.brand() != Some("RegExp") {
            return None;
        }

        Some(object.regexp().map_or_else(
            || (String::new(), String::new()),
            |slots| (slots.source.clone(), slots.flags.clone()),
        ))
    }

    /// Compile a RegExp pattern, reusing this interpreter's recent
    /// compilation of the same pattern and flags. Compiling dominated every
    /// `exec`, `test`, `match`, `replace` and `split` call: about 670 us per
    /// `re.exec` in a loop. A compiled `Regex` is immutable, so reuse cannot
    /// change a result. Guest code chooses the patterns, so only short
    /// patterns whose compiled form fits the cache limits are kept; any other
    /// pattern compiles under the default limits every time, as before.
    pub(super) fn compile_regexp_pattern(
        &self,
        pattern: &str,
        flags: &str,
    ) -> Result<CompiledRegExp, InterpreterError> {
        if pattern.len() > REGEXP_CACHE_MAX_PATTERN_BYTES {
            return Self::build_regexp(pattern, flags);
        }
        if let Some(regex) = self
            .regexp_cache
            .borrow()
            .iter()
            .find(|(cached_pattern, cached_flags, _)| {
                cached_pattern == pattern && cached_flags == flags
            })
            .map(|(_, _, regex)| regex.clone())
        {
            return Ok(regex);
        }
        let mut builder = Self::regexp_builder(pattern, flags)?;
        let built = match Self::preferred_backtracking_matcher(pattern, flags) {
            Some(regexp) => Ok(regexp),
            None => builder
                .size_limit(REGEXP_CACHE_MAX_PROGRAM_BYTES)
                .dfa_size_limit(REGEXP_CACHE_MAX_DFA_BYTES)
                .build()
                .map(|regex| {
                    CompiledRegExp::automaton_with_cache_limits(
                        regex,
                        pattern,
                        flags,
                        REGEXP_CACHE_MAX_PROGRAM_BYTES,
                        REGEXP_CACHE_MAX_DFA_BYTES,
                    )
                }),
        };
        let regex = match built {
            Ok(CompiledRegExp::Backtracking(regexp))
                if regexp.program_len() > REGEXP_CACHE_MAX_BACKTRACK_INSTRUCTIONS =>
            {
                return Ok(CompiledRegExp::Backtracking(regexp));
            }
            Ok(regex) => regex,
            // Too large for the cache limits, or not expressible by `regex`:
            // the default limits or the backtracking matcher decide. Only a
            // small backtracking program is kept.
            Err(_) => match Self::build_regexp(pattern, flags)? {
                CompiledRegExp::Backtracking(regexp)
                    if regexp.program_len() <= REGEXP_CACHE_MAX_BACKTRACK_INSTRUCTIONS =>
                {
                    CompiledRegExp::Backtracking(regexp)
                }
                uncached => return Ok(uncached),
            },
        };
        let mut cache = self.regexp_cache.borrow_mut();
        if cache.len() == REGEXP_CACHE_ENTRIES {
            cache.pop_front();
        }
        cache.push_back((pattern.to_string(), flags.to_string(), regex.clone()));
        Ok(regex)
    }

    pub(super) fn regexp_builder(
        pattern: &str,
        flags: &str,
    ) -> Result<RegexBuilder, InterpreterError> {
        // Both routes refuse an oversized pattern before translating or
        // parsing it (franken_engine#2).
        if pattern.len() > MAX_PATTERN_LEN {
            return Err(InterpreterError::RangeError {
                message: format!("Invalid regular expression: {PATTERN_TOO_LARGE}"),
            });
        }
        if (flags.contains('u') || flags.contains('v'))
            && regexp_syntax::property_escape_count(pattern) > regexp_syntax::MAX_PROPERTY_ESCAPES
        {
            return Err(InterpreterError::RangeError {
                message: format!(
                    "Invalid regular expression: {}",
                    regexp_syntax::TOO_MANY_PROPERTY_ESCAPES
                ),
            });
        }
        // The backtracking parser refuses these; the `regex` crate would
        // compile them as nested repetitions.
        if regexp_syntax::has_nested_quantifier(pattern, flags) {
            return Err(InterpreterError::TypeError {
                expected: "valid RegExp pattern".to_string(),
                got: "Nothing to repeat".to_string(),
            });
        }
        let mut case_insensitive = false;
        let mut multi_line = false;
        let mut dot_matches_new_line = false;

        for flag in flags.chars() {
            match flag {
                'i' => case_insensitive = true,
                'm' => multi_line = true,
                's' => dot_matches_new_line = true,
                'g' | 'u' | 'y' | 'd' | 'v' => {}
                other => {
                    return Err(InterpreterError::TypeError {
                        expected: "supported RegExp flag".to_string(),
                        got: other.to_string(),
                    });
                }
            }
        }

        let mut builder = RegexBuilder::new(&regexp_syntax::js_pattern_to_rust(pattern, flags));
        builder
            .case_insensitive(case_insensitive)
            .multi_line(multi_line)
            .dot_matches_new_line(dot_matches_new_line)
            .unicode(true);
        Ok(builder)
    }

    /// Local modifiers and some repetitions need ECMAScript matching even
    /// when the automaton accepts the pattern's spelling.
    fn preferred_backtracking_matcher(pattern: &str, flags: &str) -> Option<CompiledRegExp> {
        BacktrackRegExp::preferred(pattern, flags)
            .map(|regexp| CompiledRegExp::Backtracking(Rc::new(regexp)))
    }

    /// Compile under the default limits: the `regex` crate for the patterns
    /// it can express, the backtracking matcher for look-around,
    /// backreferences, repetitions with ES2020-only results and the rest. A
    /// pattern neither accepts is invalid.
    pub(super) fn build_regexp(
        pattern: &str,
        flags: &str,
    ) -> Result<CompiledRegExp, InterpreterError> {
        let builder = Self::regexp_builder(pattern, flags)?;
        if let Some(regexp) = Self::preferred_backtracking_matcher(pattern, flags) {
            return Ok(regexp);
        }
        if let Ok(regex) = builder.build() {
            return Ok(CompiledRegExp::automaton(regex, pattern, flags));
        }
        BacktrackRegExp::new(pattern, flags)
            .map(|regexp| CompiledRegExp::Backtracking(Rc::new(regexp)))
            .map_err(|message| InterpreterError::TypeError {
                expected: "valid RegExp pattern".to_string(),
                got: message,
            })
    }

    /// The native-retention budget of one global RegExp operation: the
    /// guest's remaining memory headroom (franken_engine#2). Results a global
    /// match, replace or split holds natively before they reach the guest
    /// heap are charged here, so a match matrix the guest could never hold
    /// fails closed instead of being built first.
    pub(super) fn regexp_retention_budget(&self) -> RetentionBudget {
        let used = self.total_memory_bytes_from_base(self.estimated_memory_bytes);
        RetentionBudget::new(self.config.max_total_memory_bytes.saturating_sub(used))
    }

    pub(super) fn regexp_global_match_error(&self, error: GlobalMatchError) -> InterpreterError {
        match error {
            GlobalMatchError::Interpreter(error) => error,
            GlobalMatchError::Retention { requested_bytes } => self.memory_budget_error(
                self.estimated_memory_bytes.saturating_add(requested_bytes),
                self.heap_object_count_u32(),
            ),
        }
    }

    /// [`CompiledRegExp::all_captures`] charged to `budget`.
    /// Every match of a global exec loop from position 0. A sticky pattern's
    /// loop stops at its first failure: each match must start where the
    /// previous one left lastIndex (bd-9vouw.315). The leftmost match from a
    /// position starts there whenever one can, so the sticky matches are
    /// the leading run of the leftmost ones that start where expected.
    pub(super) fn regexp_all_captures(
        &self,
        regex: &CompiledRegExp,
        subject: &JsString,
        input: &RegExpInput<'_>,
        retention: CaptureRetention,
        budget: &mut RetentionBudget,
        sticky: bool,
    ) -> Result<Vec<Captures>, InterpreterError> {
        let mut all = regex
            .all_captures_input(subject, input, retention, budget)
            .map_err(|error| self.regexp_global_match_error(error))?;
        if sticky {
            let bytes = input.as_bytes();
            let mut expected = 0usize;
            let contiguous = all
                .iter()
                .take_while(|spans| match spans[0] {
                    Some((from, to)) if from == expected => {
                        // The exec loop's AdvanceStringIndex past an empty
                        // match, as all_captures steps.
                        expected = if from == to {
                            regexp_input::next_code_point_byte_offset(bytes, to)
                        } else {
                            to
                        };
                        true
                    }
                    _ => false,
                })
                .count();
            all.truncate(contiguous);
        }
        Ok(all)
    }

    /// Charge `bytes` of native result text to `budget`.
    pub(super) fn regexp_charge_retained(
        &self,
        budget: &mut RetentionBudget,
        bytes: usize,
    ) -> Result<(), InterpreterError> {
        budget
            .charge(u64::try_from(bytes).unwrap_or(u64::MAX))
            .map_err(|error| self.regexp_global_match_error(error))
    }

    pub(super) fn regexp_test_value(
        &mut self,
        receiver: &Value,
        input: &Value,
    ) -> Result<Value, InterpreterError> {
        self.regexp_test_value_from(receiver, input, None)
    }

    /// [`Self::regexp_test_value`] with `lastIndex` already coerced
    /// (`regexp_coerced_last_index`).
    pub(super) fn regexp_test_value_from(
        &mut self,
        receiver: &Value,
        input: &Value,
        last_index: Option<f64>,
    ) -> Result<Value, InterpreterError> {
        let Some((source, flags)) = self.regexp_source_flags_from_value(receiver) else {
            return Ok(Value::Bool(false));
        };
        // ES2020 21.2.5.13: test is RegExpExec(R, S) !== null, so a global or
        // sticky regex reads and advances lastIndex exactly as exec does.
        // Ignoring it made `while (re.test(s))` over a /g regex loop forever.
        if flags.contains('g') || flags.contains('y') {
            let result = self.regexp_prototype_exec_from(receiver.clone(), input, last_index)?;
            return Ok(Value::Bool(!matches!(result, Value::Null)));
        }
        let regex = self.compile_regexp_pattern(&source, &flags)?;
        let subject = match input {
            Value::Str(text) => text.clone(),
            other => JsString::from(Self::value_to_primitive_string(other)),
        };
        let prepared =
            self.prepare_regexp_input(&subject, flags.contains('u') || flags.contains('v'))?;
        // bd-9vouw.113: a successful test records the legacy statics, so it
        // needs the capture spans, not only a yes/no.
        let found = regex.captures_at_input(&subject, &prepared, 0, false)?;
        let matched = found.as_ref().is_some_and(|spans| spans[0].is_some());
        if let Some(spans) = &found {
            self.record_legacy_regexp_input_match(&subject, &prepared, spans);
        }
        Ok(Value::Bool(matched))
    }

    pub(super) fn string_match_value(
        &mut self,
        subject: &JsString,
        pattern: &Value,
    ) -> Result<Value, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Value::Object(pat_id) = pattern
            && let Some(mutation_label) = self.object_mutation_labels.get(pat_id)
        {
            observed = observed.join(mutation_label);
        }
        if let Some((source, flags)) = self.regexp_source_flags_from_value(pattern) {
            // ES2020 21.2.5.6 @@match: a non-global pattern is one
            // RegExpExec, so a sticky one matches at (and updates)
            // `lastIndex`; a global one first sets `lastIndex` to 0, which
            // is where the exec loop leaves it.
            if !flags.contains('g') {
                if observed != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(observed))?;
                }
                return self.regexp_prototype_exec(pattern.clone(), &Value::Str(subject.clone()));
            }
            if let Value::Object(regexp_id) = pattern {
                self.set_regexp_last_index(*regexp_id, 0)?;
                if observed != Label::Public {
                    self.join_object_mutation_label(*regexp_id, &observed)?;
                    let last_index_key = RuntimePropertyKey::String(JsString::from("lastIndex"));
                    self.set_own_runtime_property_label(*regexp_id, &last_index_key, &observed)?;
                }
            }
            let regex = self.compile_regexp_pattern(&source, &flags)?;
            let prepared =
                self.prepare_regexp_input(subject, flags.contains('u') || flags.contains('v'))?;
            let result_id = self.alloc_array_with_prototype(None)?;
            let mut count = 0usize;
            let mut budget = self.regexp_retention_budget();
            // A sticky loop may stop early, so its last kept match needs
            // its groups for the legacy RegExp statics.
            let sticky = flags.contains('y');
            let matches = self.regexp_all_captures(
                &regex,
                subject,
                &prepared,
                if sticky {
                    CaptureRetention::AllGroups
                } else {
                    CaptureRetention::WholeMatchExceptLast
                },
                &mut budget,
                sticky,
            )?;
            if let Some(spans) = matches.last() {
                self.record_legacy_regexp_input_match(subject, &prepared, spans);
            }
            for spans in matches {
                let Some((from, to)) = spans[0] else {
                    continue;
                };
                self.set_object_property(
                    result_id,
                    count.to_string(),
                    Value::Str(self.decode_regexp_span(subject, &prepared, from, to)?),
                )?;
                if observed != Label::Public {
                    let key = RuntimePropertyKey::String(JsString::from(count.to_string()));
                    self.set_own_runtime_property_label(result_id, &key, &observed)?;
                }
                count = count.saturating_add(1);
            }
            if observed != Label::Public {
                self.replace_pending_hostcall_result_label(Some(observed.clone()))?;
            }
            if count == 0 {
                return Ok(Value::Null);
            }
            self.set_object_property(
                result_id,
                "length".to_string(),
                Value::Int(i64::try_from(count).unwrap_or(i64::MAX)),
            )?;
            if observed != Label::Public {
                self.join_object_mutation_label(result_id, &observed)?;
                let length_key = RuntimePropertyKey::String(JsString::from("length"));
                self.set_own_runtime_property_label(result_id, &length_key, &observed)?;
            }
            return Ok(Value::Object(result_id));
        }

        // ES2020 21.1.3.11 step 3: any other value is `new RegExp(value)`.
        let regex = self.compile_regexp_pattern(&self.regexp_create_source(pattern), "")?;
        let found = self
            .regexp_exec_at(&regex, subject, 0, false, false, false)?
            .map_or(Value::Null, |(result, _)| result);
        if observed != Label::Public {
            if let Value::Object(result_id) = found {
                self.taint_regexp_exec_result(result_id, &observed)?;
            }
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(found)
    }

    /// The pattern `RegExpCreate(value, undefined)` compiles: `undefined` is
    /// the empty pattern, anything else its string.
    pub(super) fn regexp_create_source(&self, pattern: &Value) -> String {
        match pattern {
            Value::Undefined => String::new(),
            Value::Str(text) => regexp_syntax::pattern_text(text, ""),
            other => self.value_to_string(other),
        }
    }

    /// A RegExp object with the given source and flags and `lastIndex` 0.
    pub(super) fn alloc_regexp_object(
        &mut self,
        source: String,
        flags: String,
    ) -> Result<ObjectId, InterpreterError> {
        let regexp_prototype = self.ensure_builtin_prototype("RegExp")?;
        let regexp_id = self.alloc_object_with_prototype(Some(regexp_prototype))?;
        self.set_object_brand(regexp_id, "RegExp")?;
        self.set_regexp_source_and_flags(regexp_id, source, &flags)?;
        self.set_object_property(regexp_id, "lastIndex".to_string(), Value::Int(0))?;
        // `lastIndex` is an own writable, non-enumerable, non-configurable
        // data property (ES2020 21.2.3.2.2 RegExpAlloc); is-regex reads its
        // descriptor.
        self.set_own_property_attributes(
            regexp_id,
            &RuntimePropertyKey::String(JsString::from("lastIndex")),
            PropertyAttributes {
                writable: true,
                enumerable: false,
                configurable: false,
            },
        )?;
        Ok(regexp_id)
    }

    /// Write the [[OriginalSource]] and [[OriginalFlags]] slots of a RegExp
    /// ([`HeapObject::regexp`]), charging the change to the heap estimate.
    pub(super) fn set_regexp_source_and_flags(
        &mut self,
        regexp_id: ObjectId,
        source: String,
        flags: &str,
    ) -> Result<(), InterpreterError> {
        let source = Self::escape_regexp_pattern(source);
        // The `flags` getter lists the flags in "dgimsuvy" order whatever
        // order they were written in (ES2025 22.2.6.4): `/a/gd.flags` is
        // "dg". A letter outside that set stays, after them.
        let canonical: String = REGEXP_FLAG_ORDER
            .chars()
            .filter(|flag| flags.contains(*flag))
            .chain(
                flags
                    .chars()
                    .filter(|flag| !REGEXP_FLAG_ORDER.contains(*flag)),
            )
            .collect();
        let index = regexp_id.0 as usize;
        let previous = self
            .heap
            .get(index)
            .ok_or(InterpreterError::ObjectNotFound { id: regexp_id.0 })?;
        let previous_bytes = Self::estimate_heap_object_bytes(previous);
        let mut projected = previous.clone();
        projected.set_regexp(RegExpSlots {
            source,
            flags: canonical,
        });
        let projected_bytes = Self::estimate_heap_object_bytes(&projected);
        self.apply_memory_component_delta(previous_bytes, projected_bytes)?;
        self.mutate_heap(|heap| heap[index] = projected);
        Ok(())
    }

    /// Annex B `RegExp.prototype.compile(pattern, flags)` (ES2020 B.2.5.1),
    /// which was missing (bd-9vouw.241): RegExpInitialize of the receiver in
    /// place, returning it. A RegExp pattern lends its source and flags, and
    /// `flags` must then be undefined; any other pattern, and the flags, go
    /// through ToString, with undefined read as "". A pattern or flags that
    /// does not parse is a SyntaxError that leaves the receiver as it was.
    /// The new source and flags are in place before `lastIndex` is set to 0,
    /// so a read-only `lastIndex` is a TypeError after the receiver changed,
    /// as `Set(obj, "lastIndex", 0, true)` is. No-claim: a subclass instance
    /// is recompiled as in Node v22.2.0 (the legacy RegExp features proposal
    /// would make that a TypeError).
    pub(super) fn regexp_prototype_compile(
        &mut self,
        module: &Ir3Module,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let regexp_id = match receiver {
            Value::Object(id) if self.regexp_source_flags_from_object(id).is_some() => id,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "RegExp receiver for RegExp.prototype.compile".to_string(),
                    got: other.type_name().to_string(),
                });
            }
        };
        let pattern = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let flags = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public)
            .join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Value::Object(pat_id) = pattern
            && let Some(mutation_label) = self.object_mutation_labels.get(&pat_id)
        {
            observed = observed.join(mutation_label);
        }
        let (source, flags) = match self.regexp_source_flags_from_value(&pattern) {
            Some(source_and_flags) => {
                if !matches!(flags, Value::Undefined) {
                    return Err(InterpreterError::TypeError {
                        expected:
                            "undefined flags with a RegExp pattern for RegExp.prototype.compile"
                                .to_string(),
                        got: flags.type_name().to_string(),
                    });
                }
                source_and_flags
            }
            None => {
                let source = match pattern {
                    Value::Undefined => JsString::from(""),
                    _ => {
                        self.clear_pending_hostcall_result_label();
                        let text = self.builtin_arg_js_text(Some(module), args, 0)?;
                        if let Some(pending) = self.take_pending_hostcall_result_label() {
                            observed = observed.join(&pending);
                        }
                        text
                    }
                };
                let flags = match flags {
                    Value::Undefined => String::new(),
                    _ => {
                        self.clear_pending_hostcall_result_label();
                        let text = self.builtin_arg_text(Some(module), args, 1)?;
                        if let Some(pending) = self.take_pending_hostcall_result_label() {
                            observed = observed.join(&pending);
                        }
                        text
                    }
                };
                (regexp_syntax::pattern_text(&source, &flags), flags)
            }
        };
        if let Some(message) = regexp_literal_early_error(&source, &flags) {
            return Err(self.throw_syntax_error(message));
        }
        self.set_regexp_source_and_flags(regexp_id, source, &flags)?;
        self.set_regexp_last_index(regexp_id, 0)?;
        if observed != Label::Public {
            self.join_object_mutation_label(regexp_id, &observed)?;
            let last_index_key = RuntimePropertyKey::String(JsString::from("lastIndex"));
            self.set_own_runtime_property_label(regexp_id, &last_index_key, &observed)?;
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(Value::Object(regexp_id))
    }

    /// ES2020 21.1.3.12 String.prototype.matchAll: an iterator over every
    /// match of a global RegExp (a RegExp without `g` is a TypeError; any
    /// other pattern becomes `new RegExp(pattern, "g")`), each result shaped
    /// like RegExp.prototype.exec's (index, input, groups). It runs on a
    /// private clone, so the argument's own `lastIndex` is untouched, and
    /// lazily: the %RegExpStringIteratorPrototype% iterator runs one exec per
    /// `next` (they were all collected up front, so 5,000 matches of a 34 KB
    /// string were all alive at once and exceeded the memory budget,
    /// bd-9vouw.476). An empty match advances the clone by AdvanceStringIndex.
    pub(super) fn string_match_all_value(
        &mut self,
        input: &JsString,
        pattern: &Value,
        label: &Label,
    ) -> Result<Value, InterpreterError> {
        let mut effective_label = label.clone();
        if let Some(exec_ctx) = self.active_execution_context_label() {
            effective_label = effective_label.join(exec_ctx);
        }
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            effective_label = effective_label.join(&pending);
        }
        if let Value::Object(pat_id) = pattern {
            if let Some(mutation_label) = self.object_mutation_labels.get(pat_id) {
                effective_label = effective_label.join(mutation_label);
            }
            let last_index_key = RuntimePropertyKey::String(JsString::from("lastIndex"));
            effective_label =
                effective_label.join(&self.runtime_property_label(*pat_id, &last_index_key));
        }
        let (source, flags, last_index) = match self.regexp_source_flags_from_value(pattern) {
            Some((source, flags)) => {
                if !flags.contains('g') {
                    return Err(InterpreterError::TypeError {
                        expected: "global RegExp for String.prototype.matchAll".to_string(),
                        got: format!("RegExp with flags \"{flags}\""),
                    });
                }
                let last_index = match pattern {
                    Value::Object(id) => self
                        .heap
                        .get(id.0 as usize)
                        .and_then(|object| object.properties.get("lastIndex").cloned())
                        .unwrap_or(Value::Int(0)),
                    _ => Value::Int(0),
                };
                (source, flags, last_index)
            }
            None => {
                let source = self.regexp_create_source(pattern);
                (source, "g".to_string(), Value::Int(0))
            }
        };
        let full_unicode = flags.contains('u') || flags.contains('v');
        let clone = self.alloc_regexp_object(source, flags)?;
        self.set_object_property(clone, "lastIndex".to_string(), last_index)?;
        if effective_label != Label::Public {
            self.join_object_mutation_label(clone, &effective_label)?;
            let last_index_key = RuntimePropertyKey::String(JsString::from("lastIndex"));
            self.set_own_runtime_property_label(clone, &last_index_key, &effective_label)?;
        }
        self.create_regexp_string_iterator(
            Value::Object(clone),
            input.clone(),
            true,
            full_unicode,
            &effective_label,
        )
    }

    /// ES2020 21.1.3.18 String.prototype.search: the index of the first
    /// match in UTF-16 code units. Any value other than a RegExp is
    /// `new RegExp(value)`.
    pub(super) fn string_search_value(
        &mut self,
        subject: &JsString,
        pattern: &Value,
    ) -> Result<Value, InterpreterError> {
        let mut observed = self
            .take_pending_hostcall_result_label()
            .unwrap_or(Label::Public);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            observed = observed.join(exec_ctx);
        }
        if let Value::Object(pat_id) = pattern
            && let Some(mutation_label) = self.object_mutation_labels.get(pat_id)
        {
            observed = observed.join(mutation_label);
        }
        let (source, flags) = self
            .regexp_source_flags_from_value(pattern)
            .unwrap_or_else(|| (self.regexp_create_source(pattern), String::new()));
        let regex = self.compile_regexp_pattern(&source, &flags)?;
        let prepared =
            self.prepare_regexp_input(subject, flags.contains('u') || flags.contains('v'))?;
        // ES2020 21.2.5.9 @@search: RegExpExec with lastIndex 0, so a sticky
        // pattern matches only at the start (bd-9vouw.315).
        let found = regex.captures_at_input(subject, &prepared, 0, flags.contains('y'))?;
        if let Some(spans) = &found {
            self.record_legacy_regexp_input_match(subject, &prepared, spans);
        }
        if observed != Label::Public {
            self.replace_pending_hostcall_result_label(Some(observed))?;
        }
        Ok(Value::Int(
            found.and_then(|spans| spans[0]).map_or(-1, |(from, _)| {
                i64::try_from(prepared.unit_index(from)).unwrap_or(i64::MAX)
            }),
        ))
    }

    /// ES2020 21.1.3.17 String.prototype.replace and replaceAll over a string
    /// or RegExp search value. A callable replacer receives (match, ...groups,
    /// offset, string) with the UTF-16 offset; otherwise the replacement is a
    /// GetSubstitution template.
    /// ToString of a replace value or a replacer's result: observable for an
    /// object (its toString or valueOf runs) and a TypeError for a Symbol;
    /// any other primitive converts without guest code (bd-9vouw.358).
    pub(super) fn replacement_to_string(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
    ) -> Result<JsString, InterpreterError> {
        if let Value::Str(text) = value {
            return Ok(text.clone());
        }
        if value.is_object_like() || matches!(value, Value::Symbol(_)) {
            let value = value.clone();
            return self.scoped_conversion(|this| this.conversion_to_string(module, value));
        }
        Ok(JsString::from(self.value_to_string(value)))
    }

    pub(super) fn string_replace_js(
        &mut self,
        module: Option<&Ir3Module>,
        subject: &JsString,
        search: &Value,
        replace: &Value,
        all: bool,
        mut label: Label,
    ) -> Result<Value, InterpreterError> {
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        if let Some(pending) = self.take_pending_hostcall_result_label() {
            label = label.join(&pending);
        }
        if let Value::Object(search_id) = search
            && let Some(mutation_label) = self.object_mutation_labels.get(search_id)
        {
            label = label.join(mutation_label);
        }
        let regexp = self.regexp_source_flags_from_value(search);
        let full_unicode = regexp
            .as_ref()
            .is_some_and(|(_, flags)| flags.contains('u') || flags.contains('v'));
        let prepared = self.prepare_regexp_input(subject, full_unicode)?;
        let input = prepared.as_bytes();
        type RegExpReplaceMatch = (usize, usize, Vec<Option<Vec<u8>>>);
        let mut matches: Vec<RegExpReplaceMatch> = Vec::new();
        let mut group_names: Vec<Option<String>> = Vec::new();
        // Every match is held natively until the output is built, so the
        // match list is charged to the guest's memory headroom
        // (franken_engine#2).
        // A replaceValue that is not callable is ToString'd before anything
        // is matched (ES2020 21.2.5.8 step 6, 21.1.3.17 step 5): an object's
        // own toString or valueOf runs, and its throw is the call's; a direct
        // `re[Symbol.replace](s, obj)` read it as "[object Object]"
        // (bd-9vouw.358).
        let callable = replace.is_callable();
        let template_value = if callable {
            JsString::from("")
        } else {
            self.clear_pending_hostcall_result_label();
            let text = self.replacement_to_string(module, replace)?;
            if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                label = label.join(&coercion_label);
            }
            text
        };
        let template = self.prepare_regexp_input(&template_value, full_unicode)?;
        let mut budget = self.regexp_retention_budget();
        let match_entry_bytes = std::mem::size_of::<RegExpReplaceMatch>();
        if let Some((source, flags)) = regexp {
            let regex = self.compile_regexp_pattern(&source, &flags)?;
            group_names = regex.group_names().into_iter().skip(1).collect();
            // ES2020 21.2.5.8 @@replace: a global pattern first sets
            // `lastIndex` to 0 (the exec loop leaves it there); a sticky
            // one matches only at `lastIndex` and updates it.
            let regexp_id = match search {
                Value::Object(id) => Some(*id),
                _ => None,
            };
            let found = if all || flags.contains('g') {
                if flags.contains('g')
                    && let Some(regexp_id) = regexp_id
                {
                    // Which expression this is shows only if it moves.
                    let key = RuntimePropertyKey::String(JsString::from("lastIndex"));
                    let at_start = self.heap.get(regexp_id.0 as usize).is_some_and(|regexp| {
                        regexp.own_runtime_property_value(&key) == Some(Value::Int(0))
                    });
                    if !at_start {
                        self.raise_for_kept_state(module, &label)?;
                    }
                    self.set_regexp_last_index(regexp_id, 0)?;
                }
                self.regexp_all_captures(
                    &regex,
                    subject,
                    &prepared,
                    CaptureRetention::AllGroups,
                    &mut budget,
                    flags.contains('y'),
                )?
            } else if flags.contains('y')
                && let Some(regexp_id) = regexp_id
            {
                self.raise_for_kept_state(module, &label)?;
                self.sticky_regexp_captures(regexp_id, &regex, subject, &prepared)?
                    .into_iter()
                    .collect()
            } else {
                regex
                    .captures_at_input(subject, &prepared, 0, false)?
                    .into_iter()
                    .collect()
            };
            if let Some(spans) = found.last() {
                self.record_legacy_regexp_input_match(subject, &prepared, spans);
            }
            for spans in found {
                let Some((start, end)) = spans[0] else {
                    continue;
                };
                // Group text is copied out per match and can overlap
                // (`(?=(.*))`), so it is charged to the same budget.
                let group_bytes = spans[1..]
                    .iter()
                    .flatten()
                    .fold(0usize, |total, (from, to)| total.saturating_add(to - from))
                    .saturating_add(
                        spans
                            .len()
                            .saturating_mul(std::mem::size_of::<Option<Vec<u8>>>()),
                    )
                    .saturating_add(match_entry_bytes);
                self.regexp_charge_retained(&mut budget, group_bytes)?;
                let groups = spans[1..]
                    .iter()
                    .map(|group| group.map(|(from, to)| input[from..to].to_vec()))
                    .collect();
                matches.push((start, end, groups));
            }
        } else {
            let needle_value = match search {
                Value::Str(text) => text.clone(),
                other => JsString::from(self.value_to_string(other)),
            };
            let needle = self.prepare_regexp_input(&needle_value, full_unicode)?;
            self.regexp_charge_retained(&mut budget, needle.retained_bytes() as usize)?;
            let text_input = prepared.text();
            let needle = needle.text();
            if !all {
                if let Some(index) = text_input.find(needle) {
                    matches.push((index, index + needle.len(), Vec::new()));
                }
            } else if needle.is_empty() {
                for (index, _) in text_input.char_indices() {
                    self.regexp_charge_retained(&mut budget, match_entry_bytes)?;
                    matches.push((index, index, Vec::new()));
                }
                matches.push((text_input.len(), text_input.len(), Vec::new()));
            } else {
                let mut position = 0;
                while let Some(offset) = text_input[position..].find(needle) {
                    self.regexp_charge_retained(&mut budget, match_entry_bytes)?;
                    let start = position + offset;
                    matches.push((start, start + needle.len(), Vec::new()));
                    position = start + needle.len();
                }
            }
        }
        let mut output = self.prepare_regexp_output(input.len(), full_unicode)?;
        let mut last = 0usize;
        // Names are identifiers, not matcher units. The replacement template
        // uses the encoded carrier too, so compare it with encoded names
        // while keeping the original names on a callback's groups object.
        let needs_names = !callable
            && group_names.iter().any(Option::is_some)
            && template.as_bytes().windows(2).any(|pair| pair == b"$<");
        let substitution_names: Vec<Option<Vec<u8>>> = if needs_names {
            group_names
                .iter()
                .map(|name| {
                    name.as_ref().map(|name| {
                        RegExpInput::encode(&JsString::from(name.as_str()), full_unicode)
                            .into_owned()
                            .into_bytes()
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        // The replacer's position (UTF-16) is counted on from the previous
        // match (matches come in order) and its string argument is made
        // once: decoding the prefix and copying the subject per call made a
        // callback replace over a long string quadratic (bd-9vouw.480).
        let mut position_cursor = (0usize, 0usize);
        let subject_value = callable.then(|| Value::Str(subject.clone()));
        for (start, end, groups) in matches {
            self.append_regexp_output_bytes(&mut output, &input[last..start])?;
            let matched = &input[start..end];
            if let Some(subject_value) = &subject_value {
                let mut arguments = Vec::with_capacity(groups.len() + 3);
                arguments.push(Value::Str(
                    self.decode_regexp_span(subject, &prepared, start, end)?,
                ));
                for group in &groups {
                    arguments.push(match group {
                        Some(bytes) => Value::Str(self.decode_regexp_bytes(&prepared, bytes)?),
                        None => Value::Undefined,
                    });
                }
                let (cursor_byte, cursor_units) = position_cursor;
                let offset = cursor_units + prepared.unit_length_bytes(&input[cursor_byte..start]);
                position_cursor = (start, offset);
                arguments.push(Value::Int(i64::try_from(offset).unwrap_or(i64::MAX)));
                arguments.push(subject_value.clone());
                // ES2020 21.2.5.8 step 14.l: with named groups the replacer
                // also receives the groups object, as its last argument.
                let named =
                    self.regexp_named_groups(&group_names, &arguments[1..1 + groups.len()])?;
                if !matches!(named, Value::Undefined) {
                    arguments.push(named);
                }
                self.preflight_inline_method_call_with_argument_label(
                    module,
                    replace,
                    arguments.len(),
                    Some(&label),
                )?;
                let (result, callback_label) = self
                    .invoke_inline_method_call_with_argument_label_preflighted(
                        module,
                        replace.clone(),
                        Value::Undefined,
                        arguments,
                        Some(label.clone()),
                    )?;
                label = label.join(&callback_label);
                if let Some(pending) = self.take_pending_hostcall_result_label() {
                    label = label.join(&pending);
                }
                self.replace_pending_hostcall_result_label(Some(label.clone()))?;
                self.observe_scoped_callback_result()?;
                // ToString of the replacer's result (ES2020 21.1.3.17 step
                // 6.e, 21.2.5.8 step 14.l.iii): an object's own toString
                // runs, and a Symbol is a TypeError (bd-9vouw.358).
                self.clear_pending_hostcall_result_label();
                let text = self.replacement_to_string(module, &result)?;
                if let Some(coercion_label) = self.take_pending_hostcall_result_label() {
                    label = label.join(&coercion_label);
                }
                let replacement = self.prepare_regexp_input(&text, full_unicode)?;
                self.append_regexp_output_bytes(&mut output, replacement.as_bytes())?;
            } else {
                // A template can expand far beyond its own length (`$'`
                // repeated). Append directly with decoded-length admission
                // for each piece, avoiding a second replacement allocation.
                self.get_substitution(
                    matched,
                    input,
                    start,
                    end,
                    &groups,
                    &substitution_names,
                    template.as_bytes(),
                    &mut output,
                )?;
            }
            last = end;
        }
        self.append_regexp_output_bytes(&mut output, &input[last..])?;
        let result = self.decode_regexp_bytes(&prepared, output.as_bytes())?;
        self.replace_pending_hostcall_result_label(Some(label))?;
        Ok(Value::Str(result))
    }

    /// ES2020 21.1.3.17.1 GetSubstitution: `$$`, `$&`, `` $` ``, `$'`, `$n`,
    /// `$nn`, and `$<name>` when the pattern has named groups (the group's
    /// text, empty for an unknown or unmatched name; `$<` without a closing
    /// `>`, or with no named groups, stays literal). `names[i]` names
    /// `groups[i]`.
    ///
    /// Each borrowed piece is admitted against decoded string length and
    /// live native capacity before it is appended (franken_engine#2).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn get_substitution(
        &self,
        matched: &[u8],
        input: &[u8],
        start: usize,
        end: usize,
        groups: &[Option<Vec<u8>>],
        names: &[Option<Vec<u8>>],
        template: &[u8],
        output: &mut RegExpOutput,
    ) -> Result<(), InterpreterError> {
        let mut has_named_groups = names.iter().any(Option::is_some);
        // Only participating captures contribute text. Index them at the
        // first substitution so repeated $<name> tokens never rescan a
        // long list of alternatives. An empty capture is still present.
        let named_matches = std::cell::OnceCell::new();
        let group = |index: usize| {
            (1..=groups.len())
                .contains(&index)
                .then(|| groups[index - 1].as_deref().unwrap_or_default())
        };
        let mut index = 0usize;
        while index < template.len() {
            if template[index] == b'$' && index + 1 < template.len() {
                let next = template[index + 1];
                let expansion = match next {
                    b'$' => Some((b"$".as_slice(), 2)),
                    b'<' if has_named_groups => {
                        let rest = &template[index + 2..];
                        if let Some(close) = rest.iter().position(|&byte| byte == b'>') {
                            let name = &rest[..close];
                            let captures = named_matches.get_or_init(|| {
                                names
                                    .iter()
                                    .zip(groups)
                                    .filter_map(|(key, value)| {
                                        Some((key.as_deref()?, value.as_deref()?))
                                    })
                                    .collect::<std::collections::HashMap<_, _>>()
                            });
                            Some((captures.get(name).copied().unwrap_or_default(), close + 3))
                        } else {
                            // No closing bracket remains for any later $< either.
                            has_named_groups = false;
                            None
                        }
                    }
                    b'&' => Some((matched, 2)),
                    b'`' => Some((&input[..start], 2)),
                    b'\'' => Some((&input[end..], 2)),
                    b'0'..=b'9' => {
                        let first = usize::from(next - b'0');
                        let two_digit = template
                            .get(index + 2)
                            .filter(|digit| digit.is_ascii_digit())
                            .and_then(|digit| group(first * 10 + usize::from(*digit - b'0')));
                        match two_digit {
                            Some(text) => Some((text, 3)),
                            None => group(first).map(|text| (text, 2)),
                        }
                    }
                    _ => None,
                };
                if let Some((text, width)) = expansion {
                    self.append_regexp_output_bytes(output, text)?;
                    index += width;
                    continue;
                }
            }
            let width =
                regexp_input::wtf8_char_byte_len(template[index]).min(template.len() - index);
            self.append_regexp_output_bytes(output, &template[index..index + width])?;
            index += width.max(1);
        }
        Ok(())
    }

    /// Receiver-aware `Number.prototype` method seam (bd-i08nh): resolve a
    /// member access on a number PRIMITIVE (e.g. `(3.14).toFixed(2)`) to the
    /// corresponding builtin. Mirrors `string_property_value` /
    /// `array_prototype_method`. Unknown keys resolve to `undefined` (a number
    /// member access is not a TypeError in ES2020).
    pub(super) fn number_property_value(key: &str) -> Value {
        match key {
            "toFixed" => Value::BuiltinFunction(BuiltinFunction::number_to_fixed()),
            "toPrecision" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NumberToPrecision,
            )),
            "toExponential" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NumberToExponential,
            )),
            "toLocaleString" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NumberToLocaleString,
            )),
            "toString" => Value::BuiltinFunction(BuiltinFunction::number_to_string()),
            "valueOf" => Value::BuiltinFunction(BuiltinFunction::number_value_of()),
            _ => Value::Undefined,
        }
    }

    /// `Boolean.prototype` methods (ES2020 19.3.3).
    pub(super) fn boolean_prototype_method(key: &str) -> Option<Value> {
        let kind = match key {
            "toString" => BuiltinFunctionKind::BooleanPrototypeToString,
            "valueOf" => BuiltinFunctionKind::BooleanPrototypeValueOf,
            _ => return None,
        };
        Some(Value::BuiltinFunction(BuiltinFunction::new_kind(kind)))
    }

    /// ES2020 19.3.3 thisBooleanValue. Boolean.prototype is itself a Boolean
    /// object whose value is false.
    pub(super) fn this_boolean_value(&self, receiver: Value) -> Result<bool, InterpreterError> {
        match receiver {
            Value::Bool(value) => Ok(value),
            Value::Object(object_id)
                if self.builtin_prototypes.get("Boolean") == Some(&object_id) =>
            {
                Ok(false)
            }
            other => Err(InterpreterError::TypeError {
                expected: "Boolean receiver (thisBooleanValue)".to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// A string primitive's own properties: its code-unit indices and
    /// `length` (the String exotic object's own properties).
    pub(super) fn string_has_own_property(receiver: &JsString, key: &str) -> bool {
        key == "length" || Self::canonical_array_index_property(key, receiver.utf16_len()).is_some()
    }

    pub(super) fn string_own_property_value(receiver: &JsString, key: &str) -> Option<Value> {
        if key == "length" {
            return Some(Value::Int(
                i64::try_from(receiver.utf16_len()).unwrap_or(i64::MAX),
            ));
        }
        // Parse just once. Keys like "01" are ordinary names, and a
        // supplementary character occupies two independently visible units.
        let index = Self::canonical_array_index_key(key)?;
        Self::string_own_index(receiver, index)
    }

    fn string_own_index(receiver: &JsString, index: u32) -> Option<Value> {
        let unit = receiver.code_unit_at(index as usize)?;
        Some(Value::Str(JsString::from_code_units(&[unit])))
    }

    /// ES2020 6.2.4.8 GetValue on a primitive base: [[Get]] on ToObject(base)
    /// with the primitive itself as the receiver, so members a program adds
    /// to `String.prototype`, `Number.prototype`, `Boolean.prototype`,
    /// `BigInt.prototype` or `Object.prototype` are found, user definitions
    /// win over the builtins, and `constructor` is the type's constructor.
    /// The caller has already resolved the wrapper's own properties (a
    /// string's indices and length). The canonical prototypes are allocated
    /// lazily: until a program touches one, nothing can have been added to
    /// it, and its members are the static builtin tables. Nothing is
    /// allocated here. Returns the value and the object that supplied it (for
    /// the stored-label join), if any.
    pub(super) fn primitive_prototype_get(
        &mut self,
        module: &Ir3Module,
        type_name: &'static str,
        key: &RuntimePropertyKey,
        receiver: Value,
    ) -> Result<(Value, Option<ObjectId>), InterpreterError> {
        // A prototype is made on first use, and its Symbol-keyed members
        // (%Function.prototype%[@@hasInstance], bd-9vouw.268; BigInt's and
        // Symbol's @@toStringTag, bd-9vouw.270) exist only on it: a Symbol
        // read through a primitive or function materializes it, or fell
        // through to %Object.prototype% and read undefined
        // (`Object.prototype.toString.call(1n)` was "[object Object]").
        // So are %Function.prototype%'s `caller` and `arguments` accessors
        // (bd-9vouw.272).
        let restricted_function_property =
            type_name == "Function" && matches!(key.as_str(), Some("caller" | "arguments"));
        if (matches!(key, RuntimePropertyKey::Symbol(_)) || restricted_function_property)
            && canonical_builtin_prototype_name(type_name).is_some()
        {
            self.ensure_builtin_prototype(type_name)?;
        }
        if let Some(&prototype) = self.builtin_prototypes.get(type_name) {
            let value =
                self.proxy_aware_get_runtime_property(Some(module), prototype, key, receiver, 0)?;
            return Ok((value, Some(prototype)));
        }
        if let Some(name) = key.as_str() {
            if let Some(value) = self.canonical_prototype_method(type_name, name) {
                return Ok((value, None));
            }
            if name == "constructor" && type_name == "Promise" {
                return Ok((
                    self.promise_intrinsic_constructor()
                        .unwrap_or(Value::Undefined),
                    None,
                ));
            }
            if name == "constructor" && type_name == "Function" {
                return Ok((
                    Value::BuiltinFunction(BuiltinFunction::function_constructor()),
                    None,
                ));
            }
            if name == "constructor"
                && (STANDARD_CONSTRUCTOR_GLOBALS.contains(&type_name)
                    || FUNCTION_KIND_INTRINSICS.contains(&type_name))
            {
                return Ok((
                    Value::BuiltinFunction(BuiltinFunction::standard_constructor(type_name)),
                    None,
                ));
            }
        }
        if let Some(&object_prototype) = self.builtin_prototypes.get("Object") {
            let value = self.proxy_aware_get_runtime_property(
                Some(module),
                object_prototype,
                key,
                receiver,
                0,
            )?;
            return Ok((value, Some(object_prototype)));
        }
        Ok((
            key.as_str()
                .and_then(Self::object_prototype_method)
                .map_or(Value::Undefined, Value::BuiltinFunction),
            None,
        ))
    }

    /// `BigInt.prototype` methods on a BigInt primitive (ES2020 20.2.3).
    pub(super) fn bigint_property_value(key: &str) -> Value {
        match key {
            "toString" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::BigIntToString,
            )),
            "toLocaleString" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::BigIntToLocaleString,
            )),
            "valueOf" => Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::BigIntValueOf,
            )),
            _ => Value::Undefined,
        }
    }

    /// %Promise%, the constructor this realm installed as the global
    /// `Promise`, for `promise.constructor` and
    /// `Promise.prototype.constructor`; `None` once a program has replaced
    /// the global.
    pub(super) fn promise_intrinsic_constructor(&self) -> Option<Value> {
        self.materialized_intrinsic_constructor("Promise")
    }

    /// The constructor this realm installed as the global `name` when that
    /// is a materialized constructor (`Date`, `Promise`, `Function`: a
    /// builtin with its own property object), for the `constructor` of its
    /// prototype, so `new Date().constructor === Date` (rfdc keys its clone
    /// handlers by constructor). `None` once a program has replaced the
    /// global.
    pub(super) fn materialized_intrinsic_constructor(&self, name: &str) -> Option<Value> {
        let value = if let Some(binding) = self.realm_dynamic_globals.get(name) {
            binding.state.borrow().value.clone()
        } else {
            // A Script declaration moves this name from its injected cell to
            // the global object record. Retain the intrinsic identity there
            // until the program replaces the constructor.
            let global = self.realm_global_object?;
            let key = RuntimePropertyKey::String(name.into());
            if self.runtime_property_label(global, &key) != Label::Public {
                return None;
            }
            self.heap
                .get(global.0 as usize)?
                .own_runtime_property_value(&key)?
        };
        matches!(
            &value,
            Value::BuiltinFunction(builtin)
                if Self::materialized_global_prototype_name(builtin) == Some(name)
        )
        .then_some(value)
    }

    pub(super) fn promise_property_value(key: &str) -> Value {
        match key {
            "then" => Value::BuiltinFunction(BuiltinFunction::promise_then()),
            "catch" => Value::BuiltinFunction(BuiltinFunction::promise_catch()),
            "finally" => Value::BuiltinFunction(BuiltinFunction::promise_finally()),
            _ => Value::Undefined,
        }
    }

    pub(super) fn close_iterator(
        &mut self,
        module: &Ir3Module,
        iterator: Value,
        reason: IteratorCloseReason,
    ) -> Result<(), InterpreterError> {
        let handle = self.expect_iterator_handle(iterator)?;
        let (trace_index, return_target) = match self.iterator_state_mut(handle)? {
            RuntimeIteratorState::ForIn(state) => {
                state.closed = true;
                state.done = true;
                (state.trace_index, None)
            }
            RuntimeIteratorState::ForOf(state) => {
                let return_target = if state.return_called {
                    None
                } else {
                    state.iterator_receiver.clone()
                };
                state.closed = true;
                state.done = true;
                (state.trace_index, return_target)
            }
        };
        let close_reason = if reason == IteratorCloseReason::Break
            && self
                .iteration_traces
                .get(trace_index)
                .is_some_and(|trace| trace.kind == IterationKind::Destructuring)
        {
            CloseReason::DestructuringExhausted
        } else {
            Self::close_reason_from_ir(reason)
        };

        let Some(receiver) = return_target else {
            self.record_iterator_close_event(
                trace_index,
                close_reason,
                false,
                IterationCompletion::Normal,
            );
            return Ok(());
        };
        let return_method = self.iterator_protocol_method(
            module,
            receiver.clone(),
            &RuntimePropertyKey::String(JsString::from("return")),
        )?;
        let Some(return_method) = return_method else {
            self.record_iterator_close_event(
                trace_index,
                close_reason,
                false,
                IterationCompletion::Normal,
            );
            return Ok(());
        };

        if let RuntimeIteratorState::ForOf(state) = self.iterator_state_mut(handle)? {
            state.return_called = true;
        }
        let lookup_label = self.pending_hostcall_result_label.clone();
        let (invocation, callback_started) = self
            .invoke_inline_method_call_tracking_callback_start(
                Some(module),
                return_method,
                receiver,
                Vec::new(),
                lookup_label,
            );
        let result = match invocation {
            Ok((result, label)) => {
                // Validating the callback result is observable even when it
                // is rejected. Preserve its provenance on the TypeError path.
                self.join_into_pending_hostcall_result_label(Some(label))?;
                self.observe_scoped_callback_result()?;
                result
            }
            Err(error) => {
                if callback_started {
                    self.record_iterator_close_event(
                        trace_index,
                        close_reason,
                        true,
                        IterationCompletion::CloseThrew,
                    );
                }
                return Err(error);
            }
        };
        if !result.is_object_like() {
            if callback_started {
                self.record_iterator_close_event(
                    trace_index,
                    close_reason,
                    true,
                    IterationCompletion::InvalidResult,
                );
            }
            return Err(self.not_an_iterator_result(Some(module), &result));
        }
        if callback_started {
            self.record_iterator_close_event(
                trace_index,
                close_reason,
                true,
                IterationCompletion::Normal,
            );
        }
        Ok(())
    }

    pub(super) fn prototype_chain_contains(
        &self,
        object_id: ObjectId,
        prototype: ObjectId,
    ) -> Result<bool, InterpreterError> {
        let mut current = self.observable_prototype_link(
            self.heap
                .get(object_id.0 as usize)
                .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?,
            object_id,
        );
        let mut depth = 0u32;
        let mut visited = ChainGuard::default();
        visited.insert(object_id);

        while let Some(id) = current {
            if id == prototype {
                return Ok(true);
            }
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH || !visited.insert(id) {
                return Ok(false);
            }
            current = self.observable_prototype_link(
                self.heap
                    .get(id.0 as usize)
                    .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?,
                id,
            );
            depth += 1;
        }

        Ok(false)
    }

    /// The [[Prototype]] link user code observes (bd-9vouw.34). Ordinary
    /// objects and arrays are allocated without a stored link. Unless that
    /// link was explicitly nulled, it is the realm's %Array.prototype%
    /// (arrays) or %Object.prototype%. Only allocated intrinsics are
    /// followed. On a missing link, the terminal object's null flag
    /// distinguishes a detached chain from an implicit default prototype.
    pub(super) fn observable_prototype_link(
        &self,
        object: &HeapObject,
        id: ObjectId,
    ) -> Option<ObjectId> {
        if object.prototype.is_some() || object.is_null_prototype {
            return object.prototype;
        }
        let object_prototype = self.builtin_prototypes.get("Object").copied();
        if object_prototype == Some(id) {
            return None;
        }
        if object.is_array
            && let Some(array_prototype) = self.builtin_prototypes.get("Array").copied()
            && array_prototype != id
        {
            return Some(array_prototype);
        }
        object_prototype
    }

    /// [`Self::observable_prototype_link`] by id.
    pub(super) fn observable_prototype_of(&self, id: ObjectId) -> Option<ObjectId> {
        self.heap
            .get(id.0 as usize)
            .and_then(|object| self.observable_prototype_link(object, id))
    }

    /// Whether `object.__proto__` reaches %Object.prototype%'s `__proto__`
    /// accessor (Annex B.2.2.1): neither the receiver nor any object before
    /// %Object.prototype% on its chain has an own `__proto__`, and the chain
    /// does reach %Object.prototype%. Otherwise `__proto__` is an ordinary
    /// property name: an own data property (JSON.parse, defineProperty,
    /// spread) is read and written as data, and a null-prototype object has
    /// no such accessor, so a read is undefined and a write defines it
    /// (bd-9vouw.318). A Proxy receiver keeps the accessor path, whose
    /// setter runs its setPrototypeOf trap (bd-9vouw.311).
    pub(super) fn proto_key_reaches_accessor(&self, id: ObjectId) -> bool {
        let key = RuntimePropertyKey::String(JsString::from("__proto__"));
        let object_prototype = self.builtin_prototypes.get("Object").copied();
        let mut current = id;
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some(object) = self.heap.get(current.0 as usize) else {
                return false;
            };
            if object.brand() == Some(PROXY_TYPE_TAG) {
                return current == id;
            }
            if object.contains_own_runtime_property(&key) {
                return false;
            }
            // Unless `delete Object.prototype.__proto__` removed it
            // (bd-9vouw.284).
            if Some(current) == object_prototype {
                return !self.virtual_own_property_deleted(current, &key);
            }
            // An implicit link is followed (%Array.prototype% for an array,
            // then %Object.prototype%), so a redefined or deleted
            // Object.prototype.__proto__ is seen (bd-9vouw.284); an
            // unallocated %Object.prototype% is pristine, an explicit null
            // ends the chain without the accessor.
            match self.observable_prototype_link(object, current) {
                Some(next) => current = next,
                None => return !object.is_null_prototype,
            }
        }
        false
    }

    /// [[GetPrototypeOf]] of an ordinary object, allocating the default
    /// intrinsic the first time user code observes it (bd-9vouw.34).
    pub(super) fn ordinary_get_prototype_of(
        &mut self,
        id: ObjectId,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        let object = self
            .heap
            .get(id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
        if object.prototype.is_some() || object.is_null_prototype {
            return Ok(object.prototype);
        }
        let is_array = object.is_array;
        let object_prototype = self.ensure_builtin_prototype("Object")?;
        if object_prototype == id {
            return Ok(None);
        }
        if is_array {
            let array_prototype = self.ensure_builtin_prototype("Array")?;
            if array_prototype != id {
                return Ok(Some(array_prototype));
            }
        }
        Ok(Some(object_prototype))
    }

    /// Store `prototype` as `id`'s [[Prototype]]; `None` is an explicit null.
    pub(super) fn store_prototype_link(&mut self, id: ObjectId, prototype: Option<ObjectId>) {
        self.mutate_heap(|heap| {
            if let Some(object) = heap.get_mut(id.0 as usize) {
                object.prototype = prototype;
                object.is_null_prototype = prototype.is_none();
            }
        });
    }

    /// Whether `needle` is on the [[Prototype]] chain of the object-like
    /// `value` (OrdinaryHasInstance step 7 and `isPrototypeOf`). A function
    /// value's chain starts at its function [[Prototype]], so
    /// `f instanceof Object` and `B instanceof Function` hold (bd-9vouw.34).
    pub(super) fn value_prototype_chain_contains(
        &mut self,
        module: Option<&Ir3Module>,
        value: &Value,
        needle: &Value,
    ) -> Result<bool, InterpreterError> {
        // A function needle is linked into chains as its own-property
        // backing object (prototype_link_for_value: `Object.create(fn)`,
        // `F.prototype = fn; new F()`), so a link to that object is the
        // function. Without a backing no object links to it.
        let needle_backing = self.own_property_holder(module, needle, false)?;
        let mut current = value.clone();
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let next = match &current {
                // Membership observes [[GetPrototypeOf]], including callable
                // Proxy traps, revocation and the provenance of ordinary links.
                Value::Object(id) => self.object_get_prototype(module, *id, 0)?,
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::CallableProxy =>
                {
                    self.object_get_prototype(module, Self::callable_proxy_record_id(builtin)?, 0)?
                }
                callable if callable.is_callable() => {
                    self.function_value_prototype(module, callable)?
                }
                // A promise (a subclass's through its prototype, bd-9vouw.137),
                // generator, async generator (its function's `prototype`) or
                // iterator continues at its prototype: `gen() instanceof
                // genFn`, `it instanceof Object` (bd-9vouw.120).
                exotic @ (Value::Promise(_)
                | Value::Generator(_)
                | Value::AsyncGeneratorObject(_)
                | Value::Iterator(_)) => {
                    let link = self.exotic_prototype_link(module, exotic)?;
                    self.prototype_value_for_link(module, link)
                }
                _ => return Ok(false),
            };
            if next == *needle
                || (needle_backing.is_some()
                    && self.own_property_holder(module, &next, false)? == needle_backing)
            {
                return Ok(true);
            }
            if matches!(next, Value::Null) {
                return Ok(false);
            }
            current = next;
        }
        Ok(false)
    }

    /// Before %Array.prototype% is allocated its virtual members belong
    /// between the array and %Object.prototype%, even for Object.create([]).
    /// Once allocated, the ordinary walk visits the actual owner, including
    /// any replacements or deletions. An explicit link always takes priority.
    fn implicit_array_prototype_value(
        &self,
        object: &HeapObject,
        key: &RuntimePropertyKey,
    ) -> Option<Value> {
        if !object.is_array
            || object.is_null_prototype
            || object.prototype.is_some()
            || self.builtin_prototypes.contains_key("Array")
        {
            return None;
        }
        match key {
            RuntimePropertyKey::String(name) => match name.as_str()? {
                "constructor" => Some(Value::BuiltinFunction(
                    BuiltinFunction::standard_constructor("Array"),
                )),
                method => Self::array_prototype_method(method).map(Value::BuiltinFunction),
            },
            RuntimePropertyKey::Symbol(symbol) if *symbol == WellKnownSymbol::Iterator.id() => {
                Some(Value::BuiltinFunction(BuiltinFunction::array_values()))
            }
            RuntimePropertyKey::Symbol(_) => None,
        }
    }

    /// The collection whose `size` accessor a [[Get]] or HasProperty of
    /// `size` on `object_id` reaches: a Map, Set or URLSearchParams
    /// instance's (implicit prototype link), or one whose chain reaches
    /// that prototype (a subclass instance, `Object.create(Map.prototype)`).
    /// An instance whose prototype was replaced has lost it (bd-qv1p8).
    pub(super) fn collection_size_owner(&self, object_id: ObjectId) -> Option<&'static str> {
        ["Map", "Set", "URLSearchParams"].into_iter().find(|owner| {
            let instance = if *owner == "URLSearchParams" {
                self.url_search_params.contains_key(&object_id)
            } else {
                self.collection_storage_id(object_id, owner).is_some()
            };
            (instance && !self.lost_standard_prototype(object_id, owner))
                || self.chain_reaches_canonical_prototype(object_id, owner)
        })
    }

    /// Walk the prototype chain to find a property value.
    pub(super) fn prototype_chain_get(
        &mut self,
        object_id: ObjectId,
        key: &str,
    ) -> Result<Value, InterpreterError> {
        self.prototype_chain_get_with_receiver(None, object_id, key, Value::Object(object_id))
    }

    pub(super) fn prototype_chain_get_with_receiver(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &str,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        self.prototype_chain_get_with_receiver_runtime(
            module,
            object_id,
            &RuntimePropertyKey::String(JsString::from(key)),
            receiver,
        )
    }

    pub(super) fn prototype_chain_get_with_receiver_runtime(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        self.prototype_chain_get_with_receiver_runtime_at_depth(module, object_id, key, receiver, 0)
    }

    /// Report the label of the property that a lookup found on `owner`. Only
    /// the lookup knows it: a caller that reads through a Proxy knows the
    /// Proxy, one that follows a function's real chain starts elsewhere
    /// (bd-9vouw.366), and what the engine looks up for itself (a species, a
    /// trap, a conversion method) has no result register. Called before an
    /// accessor runs, because the label also covers which accessor it is.
    #[inline]
    pub(super) fn observe_stored_label(
        &mut self,
        owner: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        let labelled = self
            .heap
            .get(owner.0 as usize)
            .is_some_and(|object| !object.property_labels_is_empty());
        if labelled {
            let label = self.own_stored_runtime_property_label(owner, key);
            if label != Label::Public {
                self.join_into_pending_hostcall_result_label(Some(label))?;
            }
        }
        Ok(())
    }

    /// The getter of `key`, if [[Get]] of it on this very object does nothing
    /// but run it.
    pub(super) fn own_getter(
        &self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<Value> {
        let object = self.heap.get(object_id.0 as usize)?;
        if object.is_import_meta
            || object.typed_array.is_some()
            || object.primitive_value().is_some()
            || object.brand() == Some(PROXY_TYPE_TAG)
            || self.writable_streams.contains_key(&object_id)
            || self.writable_terminal_states.contains_key(&object_id)
        {
            return None;
        }
        match object.own_runtime_property_value(key)? {
            Value::Accessor { get: Some(get), .. } => Some(get.as_ref().clone()),
            _ => None,
        }
    }

    /// [[Get]] through an own getter, for native code that puts the value into
    /// its result together with the returned label, whatever the value is.
    /// `None` if `key` is anything but such a getter: read it as usual then.
    ///
    /// `chosen` is the label of everything that selected this read. The getter
    /// counts for the run as far as that and the label of the property do. The
    /// caller must not decide anything with the value.
    pub(super) fn copied_from_getter(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
        chosen: &Label,
    ) -> Result<Option<(Value, Label)>, InterpreterError> {
        let Some(getter) = self.own_getter(object_id, key) else {
            return Ok(None);
        };
        self.observe_scoped_property_selection(object_id, key)?;
        self.capture_property_resolution_found(key, object_id, 0);
        let stored = self.own_stored_runtime_property_label(object_id, key);
        self.clear_pending_hostcall_result_label();
        self.join_into_pending_hostcall_result_label(Some(stored.join(chosen)))?;
        let (value, label) = self.invoke_callback(
            module,
            getter,
            receiver,
            Vec::new(),
            None,
            CallbackResult::Copied,
        )?;
        self.clear_pending_hostcall_result_label();
        Ok(Some((value, stored.join(&label))))
    }

    /// What the bytes, URL or cluster state behind an object was derived from.
    /// A read of the object itself joins this for the object it names. A Proxy
    /// has no such state, so forwarding to its target reports the target's.
    /// (`stream_state_label` follows a Proxy by itself.)
    fn observe_native_state(
        &mut self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        let label = [
            self.binary_read_label_ref(object_id, key),
            self.url_state_label_ref(object_id),
            self.cluster_state_label_ref(object_id),
        ]
        .into_iter()
        .flatten()
        .max()
        .filter(|label| **label != Label::Public)
        .cloned();
        self.join_into_pending_hostcall_result_label(label)
    }

    /// Preserve one traversal budget across ordinary and Proxy prototype links.
    /// A Proxy is an internal-method boundary, never a map to skip over.
    pub(super) fn prototype_chain_get_with_receiver_runtime_at_depth(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
        initial_depth: u32,
    ) -> Result<Value, InterpreterError> {
        self.validate_executable_property_key(key)?;
        if let Some(key) = key.as_str() {
            if let Some(value) = self.writable_state_view_value(object_id, key) {
                return Ok(value);
            }
            if let Some(value) = self.typed_array_indexed_get_property(object_id, key)? {
                return Ok(value);
            }
        }

        let mut id = object_id;
        let mut depth = initial_depth;
        let mut visited = ChainGuard::default();

        let ends_with_default_link = loop {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH || !visited.insert(id) {
                match self.config.witness_mode {
                    crate::deterministic_replay::WitnessMode::BoundaryOnly => {}
                    crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                        self.nondeterminism_trace
                            .deterministic_witness
                            .fold_compact_tuple(
                                super::shape_ic::COMPACT_TAG_CHAIN_LIMIT,
                                id.0,
                                super::shape_ic::compact_runtime_property_key_word(key),
                                depth.min(u16::MAX as u32) as u16,
                            );
                    }
                    crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
                    | crate::deterministic_replay::WitnessMode::ComposableV1 => {
                        // Deterministic decision: fold, don't record (bd-9vouw.18).
                        self.nondeterminism_trace.witness_full_payload(
                            self.config.witness_mode,
                            NondeterminismSource::PropertyResolution,
                            format!(
                                "chain_limit_reached:key={},depth={}",
                                key.diagnostic(),
                                depth
                            )
                            .as_bytes(),
                        );
                    }
                }
                return Ok(Value::Undefined);
            }
            if self.proxy_record(id)?.is_some() {
                return self.proxy_aware_get_runtime_property(module, id, key, receiver, depth);
            }
            if let Some(key) = key.as_str() {
                if let Some(value) = self.writable_state_view_value(id, key) {
                    return Ok(value);
                }
                if let Some(value) = self.typed_array_indexed_get_property(id, key)? {
                    return Ok(value);
                }
                if let Some(value) = self.string_wrapper_own_property(id, key) {
                    if let Some(label) = self.object_mutation_labels.get(&id).cloned()
                        && label != Label::Public
                    {
                        self.join_into_pending_hostcall_result_label(Some(label))?;
                    }
                    return Ok(value);
                }
            }
            let Some(object) = self.heap.get(id.0 as usize) else {
                return Err(InterpreterError::ObjectNotFound { id: id.0 });
            };
            let property_value = object.own_runtime_property_value(key);
            if property_value.is_none()
                && let Some(name) = key.string()
                && self.pending_namespace_export(id, name)
                && !self.linking_named_import(module, id, name)
            {
                return Err(InterpreterError::UninitializedBinding {
                    name: name.to_string(),
                });
            }
            if let Some(val) = property_value {
                // Capture property resolution success for deterministic replay
                self.capture_property_resolution_found(key, id, depth);
                self.observe_stored_label(id, key)?;
                return self.resolve_accessor_get(module, val, receiver);
            }
            // RegExp.prototype.global, Map.prototype.size, ...: accessors the
            // prototype describes without storing (bd-9vouw.162).
            if let Some(getter) = self.prototype_getter_at(id, key) {
                if let Some(module) = module {
                    self.capture_property_resolution_found(key, id, depth);
                    return self.call_prototype_getter(module, &getter, receiver);
                }
                // Native callers without guest code still need the same
                // inherited view slots. Only resolve after reaching the
                // actual getter, so own overrides and deletions still win.
                if self.builtin_prototypes.get("TypedArray") == Some(&id)
                    && let (Value::Object(view), Some(name)) = (&receiver, key.as_str())
                    && let Some(value) = self.view_internal_slot(*view, "TypedArray", name)
                {
                    self.capture_property_resolution_found(key, id, depth);
                    if let Some(label) = self.binary_size_label_ref(*view).cloned() {
                        self.json_observe_label(label)?;
                    }
                    return Ok(value);
                }
            }
            // RegExp legacy statics (`$1`-`$9`, `lastMatch`, ...) are dynamic
            // match-state views not seeded onto RegExp's materialized backing
            // object, so subclasses (`class R extends RegExp {}`) and objects
            // inheriting from `RegExp` resolve them when walking its backing.
            if let Some(name) = key.as_str()
                && is_legacy_regexp_static(name)
                && self.is_regexp_constructor_backing(id)
            {
                self.capture_property_resolution_found(key, id, depth);
                return self.legacy_regexp_static_value(name);
            }
            if let Some(val) = self.canonical_prototype_virtual_property(id, key) {
                self.capture_property_resolution_found(key, id, depth);
                return Ok(val);
            }
            if let Some(val) = self.implicit_array_prototype_value(object, key) {
                self.capture_property_resolution_found(key, id, depth + 1);
                return Ok(val);
            }
            depth += 1;
            let Some(next) = self.observable_prototype_link(object, id) else {
                // An array's implicit link may have led to a detached
                // Array.prototype. Only the actual last link decides.
                break !object.is_null_prototype;
            };
            id = next;
        };

        // The walk above already checked materialized iterator owners.
        // URLSearchParams also has an implicit native receiver (bd-9vouw.126).
        if matches!(
            key,
            RuntimePropertyKey::Symbol(symbol)
                if *symbol == WellKnownSymbol::Iterator.id()
        ) && self.url_search_params.contains_key(&object_id)
            && !self.canonical_virtual_property_deleted("URLSearchParams", key)
        {
            return Ok(Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsEntries,
            )));
        }
        if matches!(
            key,
            RuntimePropertyKey::Symbol(symbol)
                if *symbol == WellKnownSymbol::AsyncIterator.id()
        ) && self.is_native_readable(object_id)
        {
            return Ok(Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamReadableAsyncIterator,
            )));
        }
        // RegExp.prototype's symbol-keyed methods (ES2020 21.2.5.6-11), once
        // own and inherited properties have had their chance to shadow them.
        if let RuntimePropertyKey::Symbol(symbol) = key
            && let Some(method) = regexp_symbol_method_key(*symbol)
            && self.chain_has_regexp_prototype(object_id)
            && !self.canonical_virtual_property_deleted("RegExp", key)
        {
            return Ok(Value::BuiltinFunction(
                BuiltinFunction::regexp_symbol_method(method),
            ));
        }
        let Some(key_text) = key.as_str() else {
            match self.config.witness_mode {
                crate::deterministic_replay::WitnessMode::BoundaryOnly => {}
                crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                    self.nondeterminism_trace
                        .deterministic_witness
                        .fold_compact_tuple(
                            super::shape_ic::COMPACT_TAG_NOT_FOUND,
                            object_id.0,
                            super::shape_ic::compact_runtime_property_key_word(key),
                            depth.min(u16::MAX as u32) as u16,
                        );
                }
                crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
                | crate::deterministic_replay::WitnessMode::ComposableV1 => {
                    self.nondeterminism_trace.witness_full_payload(
                        self.config.witness_mode,
                        NondeterminismSource::PropertyResolution,
                        format!(
                            "property_not_found:key={},final_depth={}",
                            key.diagnostic(),
                            depth
                        )
                        .as_bytes(),
                    );
                }
            }
            return Ok(Value::Undefined);
        };
        // Consult virtual function prototypes only after real own/inherited
        // properties, including an explicitly stored undefined, have won.
        // Materialized constructors already walk their actual prototype;
        // a custom parent must not acquire Function.prototype's members.
        let authoritative_standard_backing = match module {
            Some(module) => {
                self.authoritative_standard_constructor_backing(module, &receiver, key)?
            }
            None => None,
        };
        if receiver.is_callable()
            && authoritative_standard_backing.is_none()
            && !matches!(&receiver, Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::FunctionPrototype)
            && let Some(value) = Self::function_prototype_property(key_text)
            && !self.heap.get(object_id.0 as usize).is_some_and(|object| {
                object.is_null_prototype
                    || (object.prototype.is_some()
                        && !self.chain_reaches_canonical_prototype(object_id, "Function"))
            })
            && !self.canonical_virtual_property_deleted("Function", key)
        {
            return Ok(value);
        }
        // `size` of a Map or Set is %Map.prototype% / %Set.prototype%'s
        // accessor, not an own property (bd-9vouw.140): a subclass's
        // `get size()` walked above shadows it, and its getter checks the
        // receiver (`Object.create(Map.prototype).size` throws).
        if key_text == "size"
            && let Some(module) = module
            && let Some(owner) = self.collection_size_owner(object_id)
            && !self.canonical_virtual_property_deleted(owner, key)
        {
            return self.call_prototype_getter(
                module,
                &BuiltinFunction::prototype_getter(owner, "size"),
                receiver,
            );
        }
        // URL fields are native accessors over authenticated side-table state.
        // Ordinary own and inherited properties shadow them (bd-8y0gs).
        if let Some(value) = self.url_object_property_value(object_id, key_text)? {
            return Ok(value);
        }
        // A pristine %Object.prototype% can still be implicit. The walk
        // already resolved every materialized constructor at its owner.
        if key_text == "constructor"
            && ends_with_default_link
            && !self.builtin_prototypes.contains_key("Object")
        {
            return Ok(Value::BuiltinFunction(
                BuiltinFunction::standard_constructor("Object"),
            ));
        }
        // `Error.prototype.toString` for error objects (own/inherited data
        // properties walked above still win, e.g. a user `toString`).
        if key_text == "toString"
            && self.chain_has_error_prototype(object_id)
            && !self.canonical_virtual_property_deleted("Error", key)
        {
            return Ok(Value::BuiltinFunction(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ErrorPrototypeToString,
            )));
        }

        // Map/Set exotic objects expose their prototype methods via member
        // access (bd-juodx). Like arrays, own/inherited data properties walked
        // above win first — so `m.size` resolves to the `size` data property,
        // and a user-assigned `m.set = …` shadows the builtin.
        let root_has_readable = self.readable_from_streams.contains_key(&object_id);
        let root_has_writable = self.writable_streams.contains_key(&object_id)
            || self.writable_terminal_states.contains_key(&object_id);
        let root_type_tag = if self.url_search_params.contains_key(&object_id) {
            Some("URLSearchParams")
        } else if root_has_readable && root_has_writable {
            Some(
                match self
                    .writable_streams
                    .get(&object_id)
                    .map(|state| state.flavor)
                {
                    Some(WritableStreamFlavor::Transform) => "Transform",
                    _ => "PassThrough",
                },
            )
        } else if root_has_readable {
            Some("Readable")
        } else if root_has_writable {
            Some("Writable")
        } else {
            // Typed arrays and Buffers always receive a concrete prototype
            // at allocation. A brand fallback would resurrect deleted
            // methods or bypass an explicitly replaced prototype.
            self.heap
                .get(object_id.0 as usize)
                .filter(|object| object.typed_array.is_none())
                .and_then(HeapObject::brand)
                .filter(|brand| !self.lost_standard_prototype(object_id, brand))
        };
        if let Some(tag) = root_type_tag
            && (tag != "URLSearchParams" || self.url_search_params.contains_key(&object_id))
            && let Some(builtin) = Self::collection_prototype_method(tag, key_text)
            && !self.canonical_virtual_property_deleted(tag, key)
        {
            return Ok(Value::BuiltinFunction(builtin));
        }

        // Object.prototype's methods only reach objects whose chain reaches
        // Object.prototype: `Object.create(null)` dictionaries have no
        // `toString` / `hasOwnProperty` (a key like "toString" read a builtin
        // function), matching the `in` check's rule.
        if ends_with_default_link
            && let Some(builtin) = Self::object_prototype_method(key_text)
            && !self.builtin_prototypes.contains_key("Object")
        {
            return Ok(Value::BuiltinFunction(builtin));
        }

        match self.config.witness_mode {
            crate::deterministic_replay::WitnessMode::BoundaryOnly => {}
            crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                self.nondeterminism_trace
                    .deterministic_witness
                    .fold_compact_tuple(
                        super::shape_ic::COMPACT_TAG_NOT_FOUND,
                        object_id.0,
                        crate::deterministic_replay::DeterministicEventWitness::fast_key_word(
                            key_text.as_bytes(),
                        ),
                        depth.min(u16::MAX as u32) as u16,
                    );
            }
            crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
            | crate::deterministic_replay::WitnessMode::ComposableV1 => {
                // Deterministic decision: fold, don't record (bd-9vouw.18).
                self.nondeterminism_trace.witness_full_payload(
                    self.config.witness_mode,
                    NondeterminismSource::PropertyResolution,
                    format!(
                        "property_not_found:key={},final_depth={}",
                        key.diagnostic(),
                        depth
                    )
                    .as_bytes(),
                );
            }
        }
        Ok(Value::Undefined)
    }

    /// Return whether an existing own-property read can bypass the generic
    /// proxy/prototype resolver and the special-object IFC carrier scans.
    ///
    /// This is deliberately a proof-by-exclusion fast path: every object kind
    /// whose native own-read semantics or skipped IFC carrier can affect this
    /// hit remains on the generic path. The caller still runs the typed
    /// property hook, resolves accessors, joins stored-property and destination
    /// labels, and emits the same deterministic property-resolution event.
    #[cfg(test)]
    pub(super) fn ordinary_own_property_read_fast_path_eligible(
        &self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> bool {
        self.ordinary_own_property_read_object(object_id, key)
            .is_some_and(|object| object.contains_own_runtime_property(key))
    }

    /// The object of an own-property read the fast path may serve, by the
    /// exclusions above, whether or not it has the key.
    pub(super) fn ordinary_own_property_read_object(
        &self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<&HeapObject> {
        if key.as_str() == Some("__proto__") {
            return None;
        }
        self.ordinary_own_property_read_storage(object_id)
    }

    /// Shared ordinary-object exclusions for exact strings and numeric
    /// array indices. Numeric keys cannot name the __proto__ accessor.
    pub(super) fn ordinary_own_property_read_storage(
        &self,
        object_id: ObjectId,
    ) -> Option<&HeapObject> {
        #[cfg(test)]
        if FORCE_GENERIC_OWN_PROPERTY_READS.with(std::cell::Cell::get) {
            return None;
        }
        let object = self.heap.get(object_id.0 as usize)?;
        // An own data property answers before the prototype is consulted, so
        // a prototype does not matter here (bd-9vouw.504: instances of
        // classes and constructors now take this path). Of the generic walk's
        // depth-0 special cases, a String wrapper's index/length properties
        // are the one the exclusions below do not already cover.
        if object.is_import_meta
            || object.primitive_value().is_some()
            || object.array_buffer.is_some()
            || object.typed_array.is_some()
            || object.data_view.is_some()
            || object.brand() == Some(PROXY_TYPE_TAG)
        {
            return None;
        }

        // These host-object tables are empty in almost every program: the
        // emptiness test spares a lookup per table on every read.
        fn absent<V>(table: &BTreeMap<ObjectId, V>, object_id: &ObjectId) -> bool {
            table.is_empty() || !table.contains_key(object_id)
        }
        (absent(&self.url_objects, &object_id)
            && absent(&self.url_search_params, &object_id)
            && absent(&self.cluster_facades, &object_id)
            && !self
                .cluster_facades
                .values()
                .any(|state| state.settings == object_id)
            && absent(&self.readable_from_streams, &object_id)
            && absent(&self.readable_terminal_states, &object_id)
            && absent(&self.writable_streams, &object_id)
            && absent(&self.writable_terminal_states, &object_id)
            && absent(&self.loopback_servers, &object_id)
            && absent(&self.loopback_sockets, &object_id))
        .then_some(object)
    }

    /// The fast path's read (bd-9vouw.504): the own property's value, and
    /// for a data property its stored label, one lookup each. A data
    /// property's label is final: no code runs between this read and the
    /// label join. An accessor's getter may delete or relabel the property
    /// first, so its label is read after the getter, as before.
    pub(super) fn ordinary_own_property_fast_read(
        &self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<(Value, Option<Label>)> {
        let object = self.ordinary_own_property_read_object(object_id, key)?;
        let value = match key {
            RuntimePropertyKey::String(name) => {
                self.ic_store.read_named(&object.properties, name)?
            }
            RuntimePropertyKey::Symbol(_) => object.own_runtime_property_value(key)?,
        };
        if matches!(value, Value::Accessor { .. }) {
            return Some((value, None));
        }
        // The owner is still borrowed. Do not locate the same heap slot
        // again for the common named-property path.
        let label = match key {
            RuntimePropertyKey::String(name) => object
                .property_labels()
                .and_then(|labels| labels.get_exact(name))
                .cloned()
                .unwrap_or(Label::Public),
            RuntimePropertyKey::Symbol(_) => self.own_stored_runtime_property_label(object_id, key),
        };
        Some((value, Some(label)))
    }

    /// Resolve a named data property through explicit ordinary prototype
    /// links once. No user code, hook, witness or work charge runs here. A
    /// miss must leave the entire generic read available, including its
    /// partial errors and Proxy, getter and namespace semantics.
    pub(super) fn ordinary_inherited_data_read(
        &self,
        receiver: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<InheritedDataRead> {
        let RuntimePropertyKey::String(name) = key else {
            return None;
        };
        let text = name.as_str()?;
        if text == "__proto__" || is_legacy_regexp_static(text) {
            return None;
        }
        let mut current = receiver;
        let mut object = self.ordinary_own_property_read_storage(current)?;
        object.prototype?;
        if object.contains_own_runtime_property(key) {
            return None;
        }
        let mut prefix = [receiver; 8];
        for depth in 1..=prefix.len() {
            // Explicit links exclude implicit array methods and linked
            // namespaces. A registered prototype may supply a virtual
            // getter or method ahead of the next stored property.
            if object.is_array
                || object.brand().is_some()
                || self.builtin_prototype_name(current).is_some()
            {
                return None;
            }
            prefix[depth - 1] = current;
            current = object.prototype?;
            object = self.ordinary_own_property_read_storage(current)?;
            let Some(value) = object.properties.get_exact_value(name) else {
                continue;
            };
            if matches!(value, Value::Accessor { .. }) {
                return None;
            }
            // A repeated id could not have a data property now after
            // missing it earlier in this same immutable walk. Cycles
            // therefore always fall through to the generic cycle guard.
            return Some(InheritedDataRead {
                prefix,
                depth,
                owner: current,
                value,
                label: self.own_stored_runtime_property_label(current, key),
            });
        }
        None
    }

    /// A Number's canonical array index, without ToString or allocation.
    /// All admitted values stringify as decimal digits in the canonical
    /// handler. Fractions, non-finite numbers, negative indices and 2^32-1
    /// are ordinary named properties and retain that handler.
    fn compact_numeric_array_index(value: &Value) -> Option<u32> {
        let index = match value {
            Value::Int(index) => u32::try_from(*index).ok()?,
            Value::Float(index) => {
                let number = index.inner();
                if !number.is_finite()
                    || number < 0.0
                    || number >= f64::from(u32::MAX)
                    || number.fract() != 0.0
                {
                    return None;
                }
                number as u32
            }
            _ => return None,
        };
        (index != u32::MAX).then_some(index)
    }

    /// Resolve only keys that require no coercion, heap lookup or observer.
    /// Missing indices can inherit a getter, and touching String.prototype
    /// can replace or delete a virtual method. Recheck that boundary on each
    /// read, even at the same IP in a loop.
    pub(super) fn compact_string_data_property(
        &self,
        compact: &CompactTier1Instruction,
        module: &Ir3Module,
    ) -> Option<Value> {
        let base = self.register_base;
        if u32::from(compact.lhs) >= self.config.max_registers {
            return None;
        }
        let Value::Str(text) = self
            .registers
            .get(base.checked_add(usize::from(compact.lhs))?)?
        else {
            return None;
        };
        if self
            .hook
            .as_ref()
            .is_some_and(|hook| hook.instruction_hooks_enabled())
        {
            return None;
        }
        let key = if compact.opcode == CompactTier1Opcode::GetPropertyStatic {
            module
                .constant_pool
                .get(compact.payload as usize)?
                .as_str()?
        } else {
            if u32::from(compact.rhs) >= self.config.max_registers {
                return None;
            }
            match self
                .registers
                .get(base.checked_add(usize::from(compact.rhs))?)?
            {
                Value::Str(key) => key.as_str()?,
                value => {
                    return Self::string_own_index(text, Self::compact_numeric_array_index(value)?);
                }
            }
        };
        if let Some(value) = Self::string_own_property_value(text, key) {
            return Some(value);
        }
        if self.builtin_prototypes.contains_key("String") {
            return None;
        }
        Self::string_prototype_method(key)
    }

    /// Check an own data property only when its read is entirely static.
    /// Reuse the ordinary-object exclusions used by Tier R; keys requiring
    /// conversion, accessors, exotic objects, and additional IFC provenance
    /// must enter the canonical handler before any instruction is charged.
    pub(super) fn compact_own_data_property_read(
        &self,
        compact: &CompactTier1Instruction,
        module: &Ir3Module,
    ) -> Option<(ObjectId, Value)> {
        let dst = u32::from(compact.dst);
        let obj = u32::from(compact.lhs);
        if dst >= self.config.max_registers
            || obj >= self.config.max_registers
            || self.pending_hostcall_result_label.is_some()
            || self.legacy_regexp_read_label.is_some()
            || self
                .hook
                .as_ref()
                .is_some_and(|hook| hook.instruction_hooks_enabled())
            || self
                .seeded_register_label(dst)
                .is_some_and(|label| !matches!(label, Label::Public))
        {
            return None;
        }
        let actual_obj = self.register_base.checked_add(obj as usize)?;
        let actual_dst = self.register_base.checked_add(dst as usize)?;
        if !matches!(self.register_labels.get(actual_obj), Some(Label::Public)) {
            return None;
        }
        let Value::Object(object_id) = self.registers.get(actual_obj)? else {
            return None;
        };
        // A pool operand has no key register. In particular, register zero
        // may carry an unrelated non-public label. An invalid pool index
        // must still fault on Tier R at the original instruction boundary.
        let named = |key: &JsString| {
            if key.as_str() == Some("__proto__") {
                return None;
            }
            let object = self.ordinary_own_property_read_storage(*object_id)?;
            Some((
                self.ic_store.read_named(&object.properties, key)?,
                object
                    .property_labels()
                    .and_then(|labels| labels.get_exact(key)),
            ))
        };
        let (value, stored_label) = if compact.opcode == CompactTier1Opcode::GetPropertyStatic {
            named(module.constant_pool.get(compact.payload as usize)?)?
        } else {
            if u32::from(compact.rhs) >= self.config.max_registers {
                return None;
            }
            let actual_key = self.register_base.checked_add(usize::from(compact.rhs))?;
            if !matches!(self.register_labels.get(actual_key), Some(Label::Public)) {
                return None;
            }
            match self.registers.get(actual_key)? {
                Value::Str(key) => named(key)?,
                key => {
                    let index = Self::compact_numeric_array_index(key)?;
                    let object = self.ordinary_own_property_read_storage(*object_id)?;
                    let length = object.cached_dense_length?;
                    if index >= length
                        || !self.array_cache_matches_visible_length(*object_id, length as usize)
                    {
                        return None;
                    }
                    // A hole must fall back even if a low-level cached length
                    // still covers it: its prototype can supply data or a getter.
                    (
                        object.properties.get_index_value(index)?,
                        object
                            .property_labels()
                            .and_then(|labels| labels.get_index(index)),
                    )
                }
            }
        };
        if !Self::static_register_value(&value)
            // A closure's method metadata can add its definition label even
            // when the property and operand labels are all Public.
            || matches!(value, Value::Closure(_))
            || !matches!(stored_label, None | Some(Label::Public))
            || !self.static_register_write_eligible(actual_dst, &value, &Label::Public)
        {
            return None;
        }
        Some((*object_id, value))
    }

    pub(super) fn capture_property_resolution_found(
        &mut self,
        key: &RuntimePropertyKey,
        object_id: ObjectId,
        depth: u32,
    ) {
        match self.config.witness_mode {
            crate::deterministic_replay::WitnessMode::BoundaryOnly => return,
            crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                self.nondeterminism_trace
                    .deterministic_witness
                    .fold_compact_tuple(
                        super::shape_ic::COMPACT_TAG_STRING_FOUND,
                        object_id.0,
                        super::shape_ic::compact_runtime_property_key_word(key),
                        depth.min(u16::MAX as u32) as u16,
                    );
                return;
            }
            crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
            | crate::deterministic_replay::WitnessMode::ComposableV1 => {}
        }
        self.capture_property_resolution_payload(|payload| {
            write_property_resolution_found_payload(payload, key, object_id, depth);
        });
    }

    pub(super) fn capture_own_property_resolution_found_str(
        &mut self,
        key: &str,
        object_id: ObjectId,
    ) {
        // The canonical encoder escapes the reserved property-key prefix.
        // Diagnostic tuples always use the original UTF-8 bytes.
        if key.starts_with("~pk~")
            && matches!(
                self.config.witness_mode,
                crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
                    | crate::deterministic_replay::WitnessMode::ComposableV1
            )
        {
            let runtime_key = RuntimePropertyKey::String(JsString::from(key));
            self.capture_property_resolution_found(&runtime_key, object_id, 0);
            return;
        }
        super::shape_ic::fold_own_string_property_found_mode(
            self.config.witness_mode,
            &mut self.nondeterminism_trace.deterministic_witness,
            key,
            object_id,
        );
    }

    pub(super) fn set_object_runtime_property_ref(
        &mut self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        value: Value,
    ) -> Result<(), InterpreterError> {
        if let RuntimePropertyKey::String(js_key) = key
            && let Some(name) = js_key.as_str()
            && let Some(object) = self.heap.get(object_id.0 as usize)
            && !object.is_array
            && !object.is_frozen
            && !object.properties.has_exact_only_keys()
            && let Some(slot) = object.properties.ordinary_slot_of(name)
            && let Some(delta) = object.properties.ordinary_overwrite_delta(slot, &value)
            && (self.mapped_argument_aliases.is_empty()
                || self.mapped_argument_binding(object_id, name).is_none())
        {
            return self.write_ordinary_data_slot(object_id, slot, value, delta);
        }
        self.set_object_runtime_property(object_id, key.clone(), value)
    }

    /// The caller has selected an existing data slot and ruled out mapped
    /// arguments. Keep the receiver's representation, including an inline
    /// string or a side-table cell, through both admission and publication.
    pub(super) fn write_ordinary_data_slot(
        &mut self,
        object_id: ObjectId,
        slot: usize,
        value: Value,
        (previous_bytes, new_bytes): (u64, u64),
    ) -> Result<(), InterpreterError> {
        validate_symbol_value(&self.symbol_state, &value).map_err(|got| {
            InterpreterError::TypeError {
                expected: "resolved Symbol value".to_string(),
                got,
            }
        })?;
        let requested_bytes = self
            .estimated_memory_bytes
            .saturating_sub(previous_bytes)
            .saturating_add(new_bytes);
        if self.memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes) {
            return Err(self.memory_budget_error(requested_bytes, self.heap_object_count_u32()));
        }
        let heap_index = object_id.0 as usize;
        self.mutate_heap(|heap| {
            // The heap's scalar path excludes Symbols. This path validates
            // them above and keeps their out-of-line representation.
            if let Err(value) =
                heap.overwrite_plain_ordinary_slot_with_delta(heap_index, slot, value)
            {
                heap[heap_index]
                    .properties
                    .overwrite_ordinary_slot_value(slot, value)
                    .map_err(|_| InterpreterError::TypeError {
                        expected: "writable data slot".to_string(),
                        got: "incompatible property".to_string(),
                    })?;
            }
            Ok::<_, InterpreterError>(())
        })?;
        self.estimated_memory_bytes = requested_bytes;
        self.gc_write_barrier(object_id);
        Ok(())
    }

    fn capture_index_property_resolution_found(
        &mut self,
        index: u32,
        object_id: ObjectId,
        depth: u32,
    ) {
        match self.config.witness_mode {
            crate::deterministic_replay::WitnessMode::BoundaryOnly => return,
            crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                self.nondeterminism_trace
                    .deterministic_witness
                    .fold_compact_tuple(
                        super::shape_ic::COMPACT_TAG_STRING_FOUND,
                        object_id.0,
                        super::shape_ic::fast_index_key_word(index),
                        depth.min(u16::MAX as u32) as u16,
                    );
                return;
            }
            crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
            | crate::deterministic_replay::WitnessMode::ComposableV1 => {}
        }
        self.capture_property_resolution_payload(|payload| {
            write_index_property_resolution_found_payload(payload, index, object_id, depth);
        });
    }

    fn capture_property_resolution_payload(&mut self, write_payload: impl FnOnce(&mut Vec<u8>)) {
        // Deterministic decision: fold, don't record (bd-9vouw.18). The bytes
        // go through a reused buffer: a Vec per property read was malloc and
        // free on every found [[Get]].
        let mut payload = std::mem::take(&mut self.property_witness_scratch);
        write_payload(&mut payload);
        self.nondeterminism_trace.witness_full_payload(
            self.config.witness_mode,
            NondeterminismSource::PropertyResolution,
            &payload,
        );
        if payload.capacity() <= PROPERTY_WITNESS_SCRATCH_MAX_CAPACITY {
            self.property_witness_scratch = payload;
        }
    }

    /// The call-argument scratch vectors, empty, for a call to fill
    /// (bd-9vouw.497).
    pub(super) fn take_call_argument_scratch(&mut self) -> (Vec<Value>, Vec<Label>) {
        let mut values = std::mem::take(&mut self.call_argument_value_scratch);
        let mut labels = std::mem::take(&mut self.call_argument_label_scratch);
        values.clear();
        labels.clear();
        (values, labels)
    }

    /// Keep a call's drained argument vectors for the next call, unless they
    /// grew past CALL_ARGUMENT_SCRATCH_MAX_CAPACITY.
    pub(super) fn restore_call_argument_scratch(
        &mut self,
        mut values: Vec<Value>,
        mut labels: Vec<Label>,
    ) {
        values.clear();
        labels.clear();
        if values.capacity() <= CALL_ARGUMENT_SCRATCH_MAX_CAPACITY {
            self.call_argument_value_scratch = values;
        }
        if labels.capacity() <= CALL_ARGUMENT_SCRATCH_MAX_CAPACITY {
            self.call_argument_label_scratch = labels;
        }
    }

    /// Resolve an `Array.prototype` method name to its receiver-aware builtin
    /// callable. Only `push` is wired today (bd-bg9l1.27.9 / DISC-012); the
    /// receiver-less `builtin:ArrayPrototype*` hostcalls remain the
    /// detached-function path for the others.
    pub(super) fn array_prototype_method(key: &str) -> Option<BuiltinFunction> {
        match key {
            "push" => Some(BuiltinFunction::array_push()),
            "toLocaleString" => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ArrayToLocaleString,
            )),
            "pop" => Some(BuiltinFunction::array_pop()),
            "shift" => Some(BuiltinFunction::array_shift()),
            "unshift" => Some(BuiltinFunction::array_unshift()),
            "indexOf" => Some(BuiltinFunction::array_index_of()),
            "includes" => Some(BuiltinFunction::array_includes()),
            "reverse" => Some(BuiltinFunction::array_reverse()),
            "fill" => Some(BuiltinFunction::array_fill()),
            "at" => Some(BuiltinFunction::array_at()),
            "flat" => Some(BuiltinFunction::array_flat()),
            "join" => Some(BuiltinFunction::array_join()),
            "toString" => Some(BuiltinFunction::array_to_string()),
            "forEach" => Some(BuiltinFunction::array_for_each()),
            "map" => Some(BuiltinFunction::array_map()),
            "filter" => Some(BuiltinFunction::array_filter()),
            "find" => Some(BuiltinFunction::array_find()),
            "findIndex" => Some(BuiltinFunction::array_find_index()),
            "findLast" => Some(BuiltinFunction::array_find_last()),
            "findLastIndex" => Some(BuiltinFunction::array_find_last_index()),
            "flatMap" => Some(BuiltinFunction::array_flat_map()),
            "copyWithin" => Some(BuiltinFunction::array_copy_within()),
            "some" => Some(BuiltinFunction::array_some()),
            "every" => Some(BuiltinFunction::array_every()),
            "reduce" => Some(BuiltinFunction::array_reduce()),
            "reduceRight" => Some(BuiltinFunction::array_reduce_right()),
            "sort" => Some(BuiltinFunction::array_sort()),
            "concat" => Some(BuiltinFunction::array_concat()),
            "slice" => Some(BuiltinFunction::array_slice_method()),
            "lastIndexOf" => Some(BuiltinFunction::array_last_index_of()),
            "splice" => Some(BuiltinFunction::array_splice()),
            "toReversed" => Some(BuiltinFunction::array_to_reversed()),
            "toSorted" => Some(BuiltinFunction::array_to_sorted()),
            "with" => Some(BuiltinFunction::array_with()),
            "toSpliced" => Some(BuiltinFunction::array_to_spliced()),
            "entries" => Some(BuiltinFunction::array_entries()),
            "keys" => Some(BuiltinFunction::array_keys()),
            "values" => Some(BuiltinFunction::array_values()),
            _ => None,
        }
    }

    /// Build a receiver-bound crypto method for focused interpreter tests.
    ///
    /// Production property lookup intentionally never calls this helper: all
    /// accepted crypto lifecycle operations arrive through finite HostCalls.
    /// Keeping authenticated objects methodless at the generic JS property
    /// boundary prevents computed, escaped, and excluded fluent uses from
    /// dynamically recovering privileged crypto dispatch (bd-2z157).
    #[cfg(test)]
    pub(super) fn crypto_test_method(
        &self,
        object_id: ObjectId,
        key: &str,
    ) -> Option<BuiltinFunction> {
        let state = self.crypto_objects.get(&object_id)?;
        let kind = match (state, key) {
            (
                CryptoObjectState::HashActive { .. }
                | CryptoObjectState::HashFinalized { .. }
                | CryptoObjectState::HmacActive { .. }
                | CryptoObjectState::HmacFinalized { .. }
                | CryptoObjectState::SignActive { .. }
                | CryptoObjectState::SignFinalized { .. }
                | CryptoObjectState::VerifyActive { .. }
                | CryptoObjectState::VerifyFinalized { .. }
                | CryptoObjectState::SignatureActive { .. }
                | CryptoObjectState::SignatureFinalized { .. },
                "update",
            ) => BuiltinFunctionKind::CryptoUpdate,
            (
                CryptoObjectState::SignActive { .. }
                | CryptoObjectState::SignFinalized { .. }
                | CryptoObjectState::VerifyActive { .. }
                | CryptoObjectState::VerifyFinalized { .. },
                "end",
            ) => BuiltinFunctionKind::CryptoObjectEnd,
            (
                CryptoObjectState::SignActive { .. } | CryptoObjectState::SignFinalized { .. },
                "sign",
            ) => BuiltinFunctionKind::CryptoObjectSign,
            (
                CryptoObjectState::VerifyActive { .. } | CryptoObjectState::VerifyFinalized { .. },
                "verify",
            ) => BuiltinFunctionKind::CryptoObjectVerify,
            (
                CryptoObjectState::HashActive { .. }
                | CryptoObjectState::HashFinalized { .. }
                | CryptoObjectState::HmacActive { .. }
                | CryptoObjectState::HmacFinalized { .. },
                "digest",
            ) => BuiltinFunctionKind::CryptoDigest,
            (
                CryptoObjectState::SignatureActive {
                    direction: CryptoSignatureDirection::Sign,
                    ..
                }
                | CryptoObjectState::SignatureFinalized {
                    direction: CryptoSignatureDirection::Sign,
                    ..
                },
                "sign",
            ) => BuiltinFunctionKind::CryptoSignFinal,
            (
                CryptoObjectState::SignatureActive {
                    direction: CryptoSignatureDirection::Verify,
                    ..
                }
                | CryptoObjectState::SignatureFinalized {
                    direction: CryptoSignatureDirection::Verify,
                    ..
                },
                "verify",
            ) => BuiltinFunctionKind::CryptoVerifyFinal,
            (
                CryptoObjectState::HashActive { .. } | CryptoObjectState::HashFinalized { .. },
                "copy",
            ) => BuiltinFunctionKind::CryptoCopy,
            (
                CryptoObjectState::CipherActive { .. } | CryptoObjectState::CipherFinalized { .. },
                "update",
            ) => BuiltinFunctionKind::CryptoCipherUpdate,
            (
                CryptoObjectState::CipherActive { .. } | CryptoObjectState::CipherFinalized { .. },
                "final",
            ) => BuiltinFunctionKind::CryptoCipherFinal,
            (state, "getAuthTag")
                if state.cipher_direction() == Some(CryptoCipherDirection::Encrypt) =>
            {
                BuiltinFunctionKind::CryptoGetAuthTag
            }
            (state, "setAuthTag")
                if state.cipher_direction() == Some(CryptoCipherDirection::Decrypt) =>
            {
                BuiltinFunctionKind::CryptoSetAuthTag
            }
            (state, "setAAD") if state.cipher_direction().is_some() => {
                BuiltinFunctionKind::CryptoSetAAD
            }
            (state, "setAutoPadding") if state.cipher_direction().is_some() => {
                BuiltinFunctionKind::CryptoSetAutoPadding
            }
            _ => return None,
        };
        let mut builtin = BuiltinFunction::new_kind(kind);
        builtin.bound_object = Some(object_id.0);
        Some(builtin)
    }

    /// Whether an object of a standard kind no longer inherits from the
    /// prototype of that kind, so the methods of the kind are not its own
    /// (bd-qv1p8). Streams and HTTP objects have no such prototype to lose.
    fn lost_standard_prototype(&self, object_id: ObjectId, brand: &str) -> bool {
        matches!(
            brand,
            "Map"
                | "Set"
                | "WeakMap"
                | "WeakSet"
                | "Date"
                | "RegExp"
                | "ArrayBuffer"
                | "SharedArrayBuffer"
                | "DataView"
                | "URLSearchParams"
        ) && self.heap.get(object_id.0 as usize).is_some_and(|object| {
            object.is_null_prototype
                || (object.prototype.is_some()
                    && !self.chain_reaches_canonical_prototype(object_id, brand))
        })
    }

    /// Resolve a Map/Set prototype method name to its receiver-aware builtin
    /// callable (bd-juodx). `size` is an accessor, not a method.
    pub(super) fn collection_prototype_method(
        type_tag: &str,
        key: &str,
    ) -> Option<BuiltinFunction> {
        if matches!(type_tag, "PassThrough" | "Transform") {
            return match key {
                "destroy" => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::StreamPassThroughDestroy,
                )),
                "unpipe" => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::StreamReadableUnpipe,
                )),
                _ => Self::collection_prototype_method("Readable", key)
                    .or_else(|| Self::collection_prototype_method("Writable", key)),
            };
        }
        if matches!(
            type_tag,
            "HttpServer" | "HttpClientRequest" | "HttpIncomingMessage" | "HttpServerResponse"
        ) {
            let method = match (type_tag, key) {
                ("HttpServer", "listen") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::NetServerListen,
                )),
                ("HttpServer", "address") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::NetServerAddress,
                )),
                ("HttpServer", "close") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::NetServerClose,
                )),
                ("HttpClientRequest", "write") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpClientRequestWrite,
                )),
                ("HttpClientRequest", "end") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpClientRequestEnd,
                )),
                ("HttpClientRequest", "setHeader") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpClientRequestSetHeader,
                )),
                ("HttpIncomingMessage", "setEncoding") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpIncomingMessageSetEncoding,
                )),
                ("HttpIncomingMessage", "resume") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpIncomingMessageResume,
                )),
                ("HttpIncomingMessage", "pipe") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::StreamReadablePipe,
                )),
                ("HttpServerResponse", "setHeader") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseSetHeader,
                )),
                ("HttpServerResponse", "getHeader") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseGetHeader,
                )),
                ("HttpServerResponse", "hasHeader") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseHasHeader,
                )),
                ("HttpServerResponse", "removeHeader") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseRemoveHeader,
                )),
                ("HttpServerResponse", "writeHead") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseWriteHead,
                )),
                ("HttpServerResponse", "write") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseWrite,
                )),
                ("HttpServerResponse", "end") => Some(BuiltinFunction::new_kind(
                    BuiltinFunctionKind::HttpServerResponseEnd,
                )),
                _ => None,
            };
            return method.or_else(|| Self::collection_prototype_method("EventEmitter", key));
        }
        match (type_tag, key) {
            ("Map", "set") => Some(BuiltinFunction::map_set()),
            ("Map", "get") => Some(BuiltinFunction::map_get()),
            ("Map", "has") => Some(BuiltinFunction::map_has()),
            ("Map", "delete") => Some(BuiltinFunction::map_delete()),
            ("Set", "add") => Some(BuiltinFunction::set_add()),
            ("Set", "has") => Some(BuiltinFunction::set_has()),
            ("Set", "delete") => Some(BuiltinFunction::set_delete()),
            ("Map", "clear") => Some(BuiltinFunction::map_clear()),
            ("Set", "clear") => Some(BuiltinFunction::set_clear()),
            ("Map", "forEach") => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::MapForEach)),
            ("Set", "forEach") => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::SetForEach)),
            ("Map", "keys") => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::MapKeys)),
            ("Map", "values") => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::MapValues)),
            ("Map", "entries") => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::MapEntries)),
            ("Set", "values" | "keys") => {
                Some(BuiltinFunction::new_kind(BuiltinFunctionKind::SetValues))
            }
            ("Set", "entries") => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::SetEntries)),
            ("Set", method) if set_algebra::SET_ALGEBRA_METHODS.contains(&method) => {
                Some(BuiltinFunction {
                    kind: BuiltinFunctionKind::SetMethod,
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                    iterator_handle: None,
                    bound_object: None,
                })
            }
            ("Date", "getTime") => Some(BuiltinFunction::date_get_time()),
            // Annex B B.2.4.3: the initial value of toGMTString is
            // %Date.prototype.toUTCString% itself (bd-9vouw.240).
            ("Date", "toGMTString") => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::DatePrototypeMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty("toUTCString"),
                iterator_handle: None,
                bound_object: None,
            }),
            ("Date", method) if DATE_PROTOTYPE_METHODS.contains(&method) => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::DatePrototypeMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            ("URLSearchParams", "get") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsGet,
            )),
            ("URLSearchParams", "has") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsHas,
            )),
            ("URLSearchParams", "getAll") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsGetAll,
            )),
            ("URLSearchParams", "append") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsAppend,
            )),
            ("URLSearchParams", "sort") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsSort,
            )),
            ("URLSearchParams", "delete") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsDelete,
            )),
            ("URLSearchParams", "set") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsSet,
            )),
            ("URLSearchParams", "toString") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsToString,
            )),
            ("URLSearchParams", "keys") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsKeys,
            )),
            ("URLSearchParams", "values") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsValues,
            )),
            ("URLSearchParams", "entries") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsEntries,
            )),
            ("URLSearchParams", "forEach") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::UrlSearchParamsForEach,
            )),
            // bd-3894s slice (2b): the writable `ClientRequest` returned by
            // `http.request(url[, opts])` exposes `.write`/`.end` via member access,
            // exactly like Map/Set/Date expose their methods through the `__type`
            // tag. `.write` accumulates the request body; `.end` performs the
            // deferred egress.
            ("ClientRequest", "write") => Some(BuiltinFunction::client_request_write()),
            ("ClientRequest", "end") => Some(BuiltinFunction::client_request_end()),
            ("Readable" | "PassThrough" | "Transform", "pause") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamReadablePause,
            )),
            ("Readable" | "PassThrough" | "Transform", "resume") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamReadableResume),
            ),
            ("Readable" | "PassThrough" | "Transform", "isPaused") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamReadableIsPaused),
            ),
            ("Readable" | "PassThrough" | "Transform", "push") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamReadablePush,
            )),
            ("Readable" | "PassThrough" | "Transform", "toArray") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamReadableToArray),
            ),
            ("Readable" | "PassThrough" | "Transform", "read") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamReadableRead,
            )),
            ("Readable" | "PassThrough" | "Transform", "unshift") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamReadableUnshift),
            ),
            ("Readable" | "PassThrough" | "Transform", "pipe") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamReadablePipe,
            )),
            ("Readable" | "PassThrough" | "Transform", "unpipe") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamReadableUnpipe),
            ),
            ("Readable" | "PassThrough" | "Transform", "setEncoding") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamReadableSetEncoding),
            ),
            ("Readable", "destroy") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamReadableDestroy,
            )),
            ("PassThrough", "destroy") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamPassThroughDestroy,
            )),
            ("Transform", "destroy") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamPassThroughDestroy,
            )),
            ("Writable" | "PassThrough" | "Transform", "write") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamWritableWrite,
            )),
            ("Writable" | "PassThrough" | "Transform", "end") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamWritableEnd,
            )),
            ("Writable" | "PassThrough" | "Transform", "cork") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamWritableCork,
            )),
            ("Writable" | "PassThrough" | "Transform", "uncork") => Some(
                BuiltinFunction::new_kind(BuiltinFunctionKind::StreamWritableUncork),
            ),
            ("Writable", "destroy") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::StreamWritableDestroy,
            )),
            ("NetServer" | "TlsServer", "listen") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetServerListen,
            )),
            ("NetServer" | "TlsServer", "address") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetServerAddress,
            )),
            ("NetServer" | "TlsServer", "close") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetServerClose,
            )),
            ("NetSocket" | "TlsSocket", "write") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketWrite,
            )),
            // bd-m42c2: lifecycle kill and bounded stdin bridge.
            ("ChildProcess", "kill") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ChildProcessKill,
            )),
            ("ChildProcessStdin", "write") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ChildProcessStdinWrite,
            )),
            ("ChildProcessStdin", "end") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ChildProcessStdinEnd,
            )),
            ("NetSocket" | "TlsSocket", "end") => {
                Some(BuiltinFunction::new_kind(BuiltinFunctionKind::NetSocketEnd))
            }
            ("NetSocket" | "TlsSocket", "destroy") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketDestroy,
            )),
            ("NetSocket" | "TlsSocket", "setEncoding") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketSetEncoding,
            )),
            ("NetSocket" | "TlsSocket", "pause") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketPause,
            )),
            ("NetSocket" | "TlsSocket", "resume") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketResume,
            )),
            ("NetSocket" | "TlsSocket", "ref") => {
                Some(BuiltinFunction::new_kind(BuiltinFunctionKind::NetSocketRef))
            }
            ("NetSocket" | "TlsSocket", "unref") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketUnref,
            )),
            ("NetSocket" | "TlsSocket", "setNoDelay") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketSetNoDelay,
            )),
            ("NetSocket" | "TlsSocket", "setKeepAlive") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::NetSocketSetKeepAlive,
            )),
            ("TlsSocket", "getPeerCertificate") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::TlsSocketGetPeerCertificate,
            )),
            ("TlsSocket", "getProtocol") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::TlsSocketGetProtocol,
            )),
            ("TlsSocket", "getCipher") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::TlsSocketGetCipher,
            )),
            ("TlsSocket", "isSessionReused") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::TlsSocketIsSessionReused,
            )),
            ("TlsSocket", "getSession") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::TlsSocketGetSession,
            )),
            // bd-3894s / bd-2dmnn: standalone EventEmitter objects and both HTTP
            // stream tags resolve against one receiver-aware EventEmitter method
            // surface and one listener side table.
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "on" | "addListener",
            ) => Some(BuiltinFunction::emitter_on()),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "once",
            ) => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::EmitterOnce)),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "off" | "removeListener",
            ) => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::EmitterOff)),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "removeAllListeners",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterRemoveAllListeners,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "listenerCount",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterListenerCount,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "eventNames",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterEventNames,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "prependListener",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterPrependListener,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "prependOnceListener",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterPrependOnceListener,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "emit",
            ) => Some(BuiltinFunction::new_kind(BuiltinFunctionKind::EmitterEmit)),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "getMaxListeners",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterGetMaxListeners,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "setMaxListeners",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterSetMaxListeners,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "listeners",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterListeners,
            )),
            (
                "ClientRequest" | "EventEmitter" | "Readable" | "Writable" | "NetServer"
                | "NetSocket" | "TlsServer" | "TlsSocket" | "Cluster" | "ChildProcess"
                | "ChildProcessStream",
                "rawListeners",
            ) => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::EmitterRawListeners,
            )),
            ("RegExp", "test") => Some(BuiltinFunction::regexp_test()),
            ("RegExp", "exec") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::RegExpPrototypeExec,
            )),
            ("RegExp", "toString") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::RegExpPrototypeToString,
            )),
            ("RegExp", "compile") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::RegExpPrototypeCompile,
            )),
            ("WeakRef", "deref") => {
                Some(BuiltinFunction::new_kind(BuiltinFunctionKind::WeakRefDeref))
            }
            ("FinalizationRegistry", method @ ("register" | "unregister")) => {
                Some(BuiltinFunction {
                    kind: BuiltinFunctionKind::FinalizationRegistryMethod,
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                    iterator_handle: None,
                    bound_object: None,
                })
            }
            ("WeakSet", method @ ("add" | "has" | "delete")) => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::WeakSetMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            ("TextEncoder", method @ ("encode" | "encodeInto"))
            | ("TextDecoder", method @ "decode") => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::TextCodecMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            ("WeakMap", method @ ("get" | "set" | "has" | "delete")) => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::WeakMapMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            ("SharedArrayBuffer", method @ ("slice" | "grow")) => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::SharedArrayBufferMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            ("ArrayBuffer", "slice") => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ArrayBufferSlice,
            )),
            ("ArrayBuffer", method)
                if resizable_buffers::ARRAY_BUFFER_METHODS.contains(&method) =>
            {
                Some(BuiltinFunction {
                    kind: BuiltinFunctionKind::ArrayBufferMethod,
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                    iterator_handle: None,
                    bound_object: None,
                })
            }
            ("DataView", "getUint8") => Some(BuiltinFunction::data_view_get_uint8()),
            ("DataView", "setUint8") => Some(BuiltinFunction::data_view_set_uint8()),
            ("DataView", "getInt32") => Some(BuiltinFunction::data_view_get_int32()),
            ("DataView", "setInt32") => Some(BuiltinFunction::data_view_set_int32()),
            ("DataView", "getUint32") => Some(BuiltinFunction::data_view_get_uint32()),
            ("DataView", "setUint32") => Some(BuiltinFunction::data_view_set_uint32()),
            ("DataView", method) if DATA_VIEW_METHODS.contains(&method) => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::DataViewMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            _ => None,
        }
        .or_else(|| Self::typed_array_prototype_method(type_tag, key))
    }

    pub(super) fn typed_array_prototype_method(
        type_tag: &str,
        key: &str,
    ) -> Option<BuiltinFunction> {
        TypedArrayKind::from_type_name(type_tag)?;
        match key {
            "set" => Some(BuiltinFunction::typed_array_set()),
            "subarray" => Some(BuiltinFunction::typed_array_subarray()),
            "slice" => Some(BuiltinFunction::typed_array_slice()),
            "fill" => Some(BuiltinFunction::typed_array_fill()),
            "copyWithin" => Some(BuiltinFunction::typed_array_copy_within()),
            "entries" => Some(BuiltinFunction::typed_array_entries()),
            "keys" => Some(BuiltinFunction::typed_array_keys()),
            "values" => Some(BuiltinFunction::typed_array_values()),
            method if TYPED_ARRAY_METHODS.contains(&method) => Some(BuiltinFunction {
                kind: BuiltinFunctionKind::TypedArrayMethod,
                module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                iterator_handle: None,
                bound_object: None,
            }),
            // ES2020 22.2.3: these behave as their Array.prototype namesakes
            // over the typed array's elements (%TypedArray%.prototype.toString
            // is Array.prototype.toString itself). Every one of them used to
            // throw "unsupported TypedArray method". They are distinct
            // functions that first ValidateTypedArray(this): the specifier
            // marks them for that check in dispatch.
            "toString" => Self::array_prototype_method(key),
            "join" | "indexOf" | "lastIndexOf" | "includes" | "at" | "forEach" | "reduce"
            | "reduceRight" | "find" | "findIndex" | "findLast" | "findLastIndex" | "some"
            | "every" | "toLocaleString" => {
                Self::array_prototype_method(key).map(|builtin| BuiltinFunction {
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(
                        TYPED_ARRAY_PROTOTYPE_SPECIFIER,
                    ),
                    ..builtin
                })
            }
            _ => None,
        }
    }

    pub(super) fn buffer_prototype_method(key: &str) -> Option<BuiltinFunction> {
        let kind = match key {
            // One function under both names in Node.
            "toString" | "toLocaleString" => BuiltinFunctionKind::BufferToString,
            "slice" => BuiltinFunctionKind::BufferSharedSlice,
            "subarray" => BuiltinFunctionKind::BufferSubarray,
            "indexOf" => BuiltinFunctionKind::BufferIndexOf,
            "includes" => BuiltinFunctionKind::BufferIncludes,
            "equals" => BuiltinFunctionKind::BufferEquals,
            "compare" => BuiltinFunctionKind::BufferCompare,
            "readUInt8" => BuiltinFunctionKind::BufferReadUInt8,
            "writeUInt8" => BuiltinFunctionKind::BufferWriteUInt8,
            "readUInt16LE" => BuiltinFunctionKind::BufferReadUInt16Le,
            "readUInt16BE" => BuiltinFunctionKind::BufferReadUInt16Be,
            "writeUInt16LE" => BuiltinFunctionKind::BufferWriteUInt16Le,
            "writeUInt16BE" => BuiltinFunctionKind::BufferWriteUInt16Be,
            "readInt32LE" => BuiltinFunctionKind::BufferReadInt32Le,
            "readInt32BE" => BuiltinFunctionKind::BufferReadInt32Be,
            "writeInt32LE" => BuiltinFunctionKind::BufferWriteInt32Le,
            "writeInt32BE" => BuiltinFunctionKind::BufferWriteInt32Be,
            "readUInt32LE" => BuiltinFunctionKind::BufferReadUInt32Le,
            "readUInt32BE" => BuiltinFunctionKind::BufferReadUInt32Be,
            "writeUInt32LE" => BuiltinFunctionKind::BufferWriteUInt32Le,
            "writeUInt32BE" => BuiltinFunctionKind::BufferWriteUInt32Be,
            "copy" => BuiltinFunctionKind::BufferCopy,
            "toJSON" => BuiltinFunctionKind::BufferToJson,
            "swap16" => BuiltinFunctionKind::BufferSwap16,
            "swap32" => BuiltinFunctionKind::BufferSwap32,
            "swap64" => BuiltinFunctionKind::BufferSwap64,
            name if BUFFER_NUMERIC_METHODS.contains(&name) => {
                return Some(BuiltinFunction {
                    kind: BuiltinFunctionKind::BufferNumericMethod,
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
                    iterator_handle: None,
                    bound_object: None,
                });
            }
            _ => return None,
        };
        Some(BuiltinFunction::new_kind(kind))
    }

    pub(super) fn object_prototype_method(key: &str) -> Option<BuiltinFunction> {
        match key {
            "hasOwnProperty" => Some(BuiltinFunction::object_has_own_property()),
            "propertyIsEnumerable" => Some(BuiltinFunction::object_property_is_enumerable()),
            "valueOf" => Some(BuiltinFunction::object_value_of()),
            "toString" => Some(BuiltinFunction::object_to_string()),
            "isPrototypeOf" => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ObjectPrototypeIsPrototypeOf,
            )),
            "toLocaleString" => Some(BuiltinFunction::new_kind(
                BuiltinFunctionKind::ObjectPrototypeToLocaleString,
            )),
            method if object_integrity::LEGACY_ACCESSOR_METHODS.contains(&method) => {
                Some(BuiltinFunction {
                    kind: BuiltinFunctionKind::ObjectLegacyAccessor,
                    module_specifier: BuiltinModuleSpecifier::from_nonempty(method),
                    iterator_handle: None,
                    bound_object: None,
                })
            }
            _ => None,
        }
    }

    /// Whether the callable `function` has an intrinsic own `prototype`
    /// (ordinary functions, classes, generators, constructors) as opposed to
    /// one a program defined on it.
    pub(super) fn function_has_intrinsic_prototype(&self, function: &Value) -> bool {
        // Generated functions own an ordinary descriptor on their backing
        // object, so writes, defineProperty and freeze use that authority.
        !matches!(function, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::GeneratedFunction)
            && self.object_own_property_contains(function, &Value::str("prototype"))
    }

    pub(super) fn object_own_property_contains(&self, receiver: &Value, property: &Value) -> bool {
        let property_key = self.executable_property_key_from_value(property);
        if self
            .validate_executable_property_key(&property_key)
            .is_err()
        {
            return false;
        }
        if let Some(key) = property_key.as_str() {
            match receiver {
                Value::Function(_) => return matches!(key, "name" | "length" | "prototype"),
                Value::Closure(closure_id) => {
                    // Concise methods and arrow functions have no `prototype`.
                    return if self.closure_method_metadata.contains_key(closure_id)
                        || self.arrow_lexical_this.contains_key(closure_id)
                    {
                        matches!(key, "name" | "length")
                    } else {
                        matches!(key, "name" | "length" | "prototype")
                    };
                }
                Value::GeneratorFunction(_) | Value::AsyncGeneratorFunction(_) => {
                    return matches!(key, "name" | "length" | "prototype");
                }
                Value::AsyncFunction(_) => return matches!(key, "name" | "length"),
                // bd-9vouw.17: every standard constructor but Proxy has an own
                // `prototype` (ES2020 26.2.2), as do Date and Promise.
                Value::BuiltinFunction(builtin) if key == "prototype" => {
                    if builtin.kind == BuiltinFunctionKind::GeneratedFunction {
                        return true;
                    }
                    if builtin.kind == BuiltinFunctionKind::NativeNetFunction {
                        return &*builtin.module_specifier != "builtin:TlsGetCiphers";
                    }
                    if Self::materialized_global_prototype_name(builtin).is_some() {
                        return true;
                    }
                    if builtin.kind == BuiltinFunctionKind::StandardConstructor {
                        return Self::standard_constructor_name(builtin)
                            .is_ok_and(|name| name != "Proxy");
                    }
                }
                _ => {}
            }
        }
        // A string primitive's own properties are its indices and `length`
        // (ToObject(this) in Object.prototype.hasOwnProperty).
        if let (Value::Str(text), Some(key)) = (receiver, property_key.as_str()) {
            return Self::string_has_own_property(text, key);
        }
        let Value::Object(object_id) = receiver else {
            return false;
        };
        if property_key
            .as_str()
            .is_some_and(|key| self.string_wrapper_own_property(*object_id, key).is_some())
        {
            return true;
        }
        if let RuntimePropertyKey::String(key) = &property_key
            && !self.own_runtime_property_visible(*object_id, key)
        {
            return false;
        }
        self.heap
            .get(object_id.0 as usize)
            .map(|object| object.contains_own_runtime_property(&property_key))
            .unwrap_or(false)
            || self
                .canonical_prototype_virtual_property(*object_id, &property_key)
                .is_some()
            // A built-in prototype's accessor (`Map.prototype.size`) is its
            // own property, as [[HasProperty]] already finds (bd-9vouw.249).
            || self
                .prototype_getter_at(*object_id, &property_key)
                .is_some()
    }

    pub(super) fn object_own_property_is_enumerable(
        &self,
        receiver: &Value,
        property: &Value,
    ) -> bool {
        if matches!(receiver, Value::BuiltinFunction(builtin)
            if builtin.kind == BuiltinFunctionKind::GeneratedFunction)
            && matches!(property, Value::Str(name) if name.as_str() == Some("prototype"))
        {
            return false;
        }
        if matches!(receiver, Value::Function(_) | Value::Closure(_)) {
            // Function `name`/`prototype` are virtual non-enumerable own
            // properties; concise methods expose only `name`.
            return false;
        }
        if let Value::Object(object_id) = receiver {
            match self.executable_property_key_from_value(property) {
                RuntimePropertyKey::String(key) => {
                    return self.ordinary_own_string_key_is_enumerable(*object_id, &key);
                }
                // A Symbol-keyed property's [[Enumerable]] decides too: it was
                // reported enumerable whenever it existed, so
                // `Set.prototype.propertyIsEnumerable(Symbol.toStringTag)`
                // was true (Test262 verifyProperty on @@toStringTag).
                // A virtual one (%Array.prototype%[@@iterator]) is not
                // enumerable: only a stored property can be.
                key @ RuntimePropertyKey::Symbol(_) => {
                    return self.heap.get(object_id.0 as usize).is_some_and(|object| {
                        object.contains_own_runtime_property(&key)
                            && object.own_property_attributes(&key).enumerable
                    });
                }
            }
        }
        self.object_own_property_contains(receiver, property)
    }

    /// Object.prototype.valueOf (ES2020 19.1.3.7): ToObject(this) — the
    /// object itself, a wrapper object included; a new wrapper object for a
    /// primitive (`typeof Object.prototype.valueOf.call(true)` is "object");
    /// a TypeError for undefined and null. Primitives came back unwrapped
    /// and undefined/null did not throw.
    pub(super) fn object_prototype_value_of_value(
        &mut self,
        receiver: Value,
    ) -> Result<Value, InterpreterError> {
        match receiver {
            Value::Undefined | Value::Null => Err(InterpreterError::TypeError {
                expected: "object-coercible this for Object.prototype.valueOf".to_string(),
                got: receiver.type_name().to_string(),
            }),
            Value::Bool(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::Str(_)
            | Value::Symbol(_)
            | Value::BigInt(_) => Ok(Value::Object(self.alloc_primitive_wrapper(receiver)?)),
            other => Ok(other),
        }
    }

    pub(super) fn object_prototype_to_string_value(&self, receiver: &Value) -> Value {
        if let Value::Iterator(handle) = receiver {
            let tag = match self.iterator_intrinsic_prototype_name(*handle) {
                MAP_ITERATOR_PROTOTYPE => "Map Iterator",
                SET_ITERATOR_PROTOTYPE => "Set Iterator",
                STRING_ITERATOR_PROTOTYPE => "String Iterator",
                _ => "Array Iterator",
            };
            return Value::str(format!("[object {tag}]"));
        }
        let Value::Object(object_id) = receiver else {
            return Value::str(Self::value_to_object_to_string_tag(receiver));
        };
        if let Some(tag) = self.data_to_string_tag(*object_id) {
            return Value::str(format!("[object {tag}]"));
        }
        Value::str(format!(
            "[object {}]",
            self.object_to_string_tag(*object_id)
        ))
    }

    /// Object.prototype.toString called as a function (ES2024 20.1.3.6):
    /// the builtinTag from the receiver's kind (IsArray looks through a
    /// Proxy, and a revoked one is a TypeError), then Get(O, @@toStringTag)
    /// on the receiver (a primitive reads its prototype's), whose String
    /// value replaces the builtinTag. Only an object whose first tag was an
    /// accessor read it (bd-9vouw.93); a function's, a primitive's, an
    /// iterator's, generator's or promise's tag was fixed by its kind, so an
    /// own `fn[Symbol.toStringTag]`, a deleted `Promise.prototype` tag or a
    /// Proxy's target were not seen (bd-9vouw.270).
    pub(super) fn object_prototype_to_string_with_getters(
        &mut self,
        module: &Ir3Module,
        receiver: &Value,
    ) -> Result<Value, InterpreterError> {
        let builtin_tag = match receiver {
            Value::Undefined => return Ok(Value::str("[object Undefined]")),
            Value::Null => return Ok(Value::str("[object Null]")),
            Value::Bool(_) => "Boolean",
            Value::Int(_) | Value::Float(_) => "Number",
            Value::Str(_) => "String",
            Value::Object(object_id)
                if self.active_proxy_record(*object_id, "IsArray")?.is_some() =>
            {
                if self.generic_is_array(*object_id)? {
                    "Array"
                } else {
                    "Object"
                }
            }
            // Typed arrays have no builtinTag of their own: theirs comes
            // from the %TypedArray.prototype% getter.
            Value::Object(object_id)
                if self
                    .heap
                    .get(object_id.0 as usize)
                    .is_some_and(|object| object.typed_array.is_some()) =>
            {
                "Object"
            }
            Value::Object(object_id) => self.object_to_string_tag(*object_id),
            callable if callable.is_callable() => "Function",
            _ => "Object",
        };
        // Guest code (a tag getter, a proxy trap) runs while native locals
        // hold values: no collection until this returns.
        self.gc_nested_request = None;
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        Ok(match self.get_v(module, receiver, &key)? {
            Value::Str(tag) => Value::str(format!("[object {tag}]")),
            _ => Value::str(format!("[object {builtin_tag}]")),
        })
    }

    /// ES2020 19.1.3.6 steps 15-16: a String-valued @@toStringTag found on
    /// the object or its prototype chain replaces the builtinTag (`Math`,
    /// `JSON`, transpiled ES modules' `Symbol.toStringTag: 'Module'`, a
    /// class's own `static [Symbol.toStringTag] = ...`). It was ignored, so
    /// `String(Math)` was "[object Object]". Only data properties are read:
    /// an accessor would need a guest call, and keeps the builtinTag.
    pub(super) fn data_to_string_tag(&self, object_id: ObjectId) -> Option<String> {
        let to_string_tag = core_symbol_id(WellKnownSymbol::ToStringTag.id());
        let mut current = Some(object_id);
        for _ in 0..MAX_PROTOTYPE_CHAIN_DEPTH {
            let id = current?;
            let object = self.heap.get(id.0 as usize)?;
            match object.properties.baseline_symbol_property(to_string_tag) {
                Some(BaselineSymbolProperty::Data(Value::Str(tag))) => {
                    return Some(tag.to_string());
                }
                Some(_) => return None,
                None => {}
            }
            current = self.observable_prototype_of(id);
        }
        None
    }

    /// ES2020 19.1.3.6: the builtinTag of an object from its internal slots
    /// (Array, Error, Date, RegExp) or, for objects whose prototype supplies a
    /// standard @@toStringTag (Map, Set, WeakMap, WeakSet, ArrayBuffer,
    /// DataView, typed arrays), that tag. Every object used to answer
    /// "[object Object]" (only arrays were told apart), so type checks such as
    /// `Object.prototype.toString.call(d) === '[object Date]'` failed and
    /// isPlainObject-style checks accepted Dates and Maps. A data @@toStringTag takes
    /// precedence ([`Self::data_to_string_tag`]). Not modelled: a guest-defined
    /// @@toStringTag getter.
    pub(super) fn object_to_string_tag(&self, object_id: ObjectId) -> &'static str {
        let Some(object) = self.heap.get(object_id.0 as usize) else {
            return "Object";
        };
        if object.is_array {
            return "Array";
        }
        // These tags are no builtinTag but the @@toStringTag data property of
        // the kind's prototype (ES2020 23.1.3.13, 24.1.4.4, ...), which
        // [`Self::data_to_string_tag`] has already looked for along the
        // object's chain. Once that prototype exists and the object's link is
        // explicit, finding none there means it was deleted or bypassed
        // (`delete WeakSet.prototype[Symbol.toStringTag]`, a null prototype):
        // "Object", not the kind (bd-9vouw.93). Before that nothing can have
        // changed it.
        let prototype_tag = |tag: &'static str| -> &'static str {
            if (object.prototype.is_some() || object.is_null_prototype)
                && self.builtin_prototypes.contains_key(tag)
            {
                "Object"
            } else {
                tag
            }
        };
        match object.primitive_value() {
            Some(Value::Bool(_)) => return "Boolean",
            Some(Value::Int(_) | Value::Float(_)) => return "Number",
            Some(Value::Str(_)) => return "String",
            Some(Value::BigInt(_)) => return prototype_tag("BigInt"),
            Some(Value::Symbol(_)) => return prototype_tag("Symbol"),
            _ => {}
        }
        if let Some(view) = &object.typed_array {
            return view.kind.type_name();
        }
        if object.data_view.is_some() {
            return prototype_tag("DataView");
        }
        if object.array_buffer.is_some() {
            return prototype_tag(if object.brand() == Some("SharedArrayBuffer") {
                "SharedArrayBuffer"
            } else {
                "ArrayBuffer"
            });
        }
        if let Some(type_tag) = object.brand() {
            match type_tag {
                "Date" => return "Date",
                "RegExp" => return "RegExp",
                "Arguments" => return "Arguments",
                "Map" => return prototype_tag("Map"),
                "Set" => return prototype_tag("Set"),
                "WeakMap" => return prototype_tag("WeakMap"),
                "WeakSet" => return prototype_tag("WeakSet"),
                "WeakRef" => return prototype_tag("WeakRef"),
                "FinalizationRegistry" => return prototype_tag("FinalizationRegistry"),
                _ => {}
            }
        }
        if object.error_data().is_some() {
            return "Error";
        }
        "Object"
    }

    /// Storage key for a Map key / Set value (bd-juodx). Every Map/Set path,
    /// including the `builtin:Map*`/`Set*` hostcalls, keys storage through
    /// this one function.
    ///
    /// The encoding is injective over SameValueZero classes:
    /// - `-0` and `+0` share `n:0`, and `1` and `1.0` share `n:1`;
    /// - Symbols, functions, closures, generators and Promises key by identity;
    /// - BigInts key by value;
    /// - strings with lone surrogates key by their exact UTF-16 code units.
    ///
    /// [`Self::collection_key_from_repr`] inverts it, so Map iteration returns
    /// the original keys.
    pub(super) fn collection_key_repr(value: &Value) -> String {
        match value {
            Value::Str(s) => match s.as_str() {
                Some(text) => format!("s:{text}"),
                None => {
                    let units: Vec<String> =
                        s.encode_utf16().map(|unit| format!("{unit:04x}")).collect();
                    format!("u:{}", units.join(","))
                }
            },
            Value::Int(i) => format!("n:{i}"),
            Value::Float(f) if f.inner() == 0.0 => "n:0".to_string(),
            Value::Float(f) => format!("n:{}", f.inner()),
            Value::Bool(b) => format!("b:{b}"),
            Value::Null => "null".to_string(),
            Value::Undefined => "undefined".to_string(),
            Value::Object(id) => format!("o:{}", id.0),
            Value::BigInt(digits) => format!("B:{digits}"),
            Value::Symbol(symbol) => format!("y:{}", symbol.0),
            Value::Function(index) => format!("F:{index}"),
            Value::Closure(index) => format!("c:{index}"),
            Value::Iterator(index) => format!("i:{index}"),
            Value::GeneratorFunction(index) => format!("gf:{index}"),
            Value::Generator(index) => format!("g:{index}"),
            Value::AsyncFunction(index) => format!("af:{index}"),
            Value::AsyncFunctionObject(index) => format!("ao:{index}"),
            Value::AsyncGeneratorFunction(index) => format!("agf:{index}"),
            Value::AsyncGeneratorObject(index) => format!("ag:{index}"),
            Value::Promise(index) => format!("p:{index}"),
            Value::BuiltinFunction(builtin) => serde_json::to_string(builtin)
                .map(|json| format!("bf:{json}"))
                .unwrap_or_else(|_| "other".to_string()),
            // Accessor records are internal descriptor payloads, never
            // JavaScript values.
            Value::Accessor { .. } => "other".to_string(),
        }
    }

    /// Set.prototype.add and Map.prototype.set store -0 as +0 (ES2020
    /// 23.2.3.1 step 4, 23.1.3.9 step 5). Map keys round-trip through
    /// [`Self::collection_key_repr`], which already maps -0 to `n:0`; Set
    /// members are stored as values and need the conversion explicitly.
    pub(super) fn collection_canonical_member(value: Value) -> Value {
        match value {
            Value::Float(number) if number.inner() == 0.0 => Value::Int(0),
            other => other,
        }
    }

    /// Invert [`Self::collection_key_repr`] for iteration.
    pub(super) fn collection_key_from_repr(repr: &str) -> Value {
        let Some((tag, payload)) = repr.split_once(':') else {
            return match repr {
                "null" => Value::Null,
                _ => Value::Undefined,
            };
        };
        let index = || payload.parse::<u32>().ok();
        let decoded = match tag {
            "s" => Some(Value::str(payload)),
            "u" => payload
                .split(',')
                .map(|unit| u16::from_str_radix(unit, 16).ok())
                .collect::<Option<Vec<u16>>>()
                .map(|units| Value::Str(JsString::from_code_units(&units))),
            "n" => Some(match payload.parse::<i64>() {
                Ok(int) => Value::Int(int),
                Err(_) => js_number_to_value(payload.parse::<f64>().unwrap_or(f64::NAN)),
            }),
            "b" => Some(Value::Bool(payload == "true")),
            "o" => index().map(|id| Value::Object(ObjectId(id))),
            "B" => Some(Value::BigInt(Arc::from(payload))),
            "y" => index().map(|id| Value::Symbol(SymbolId(id))),
            "F" => index().map(Value::Function),
            "c" => index().map(Value::Closure),
            "i" => index().map(Value::Iterator),
            "gf" => index().map(Value::GeneratorFunction),
            "g" => index().map(Value::Generator),
            "af" => index().map(Value::AsyncFunction),
            "ao" => index().map(Value::AsyncFunctionObject),
            "agf" => index().map(Value::AsyncGeneratorFunction),
            "ag" => index().map(Value::AsyncGeneratorObject),
            "p" => index().map(Value::Promise),
            "bf" => serde_json::from_str(payload)
                .ok()
                .map(Value::BuiltinFunction),
            _ => None,
        };
        decoded.unwrap_or(Value::Undefined)
    }

    /// Iteration snapshot of a Map (`[key, value]` pairs) or a Set (values),
    /// in insertion order, or `None` for any other object. Backs `for...of`,
    /// array spread and `Array.from` over collections, which previously failed
    /// with "expected callable Symbol.iterator method".
    pub(super) fn collection_iteration_values(
        &mut self,
        object_id: ObjectId,
    ) -> Result<Option<Vec<Value>>, InterpreterError> {
        if let Some(values_id) = self.collection_storage_id(object_id, "Set") {
            let values = self
                .heap
                .get(values_id.0 as usize)
                .map(|storage| storage.properties.values().cloned().collect())
                .unwrap_or_default();
            return Ok(Some(values));
        }
        let Some(entries_id) = self.collection_storage_id(object_id, "Map") else {
            return Ok(None);
        };
        let entries: Vec<(String, Value)> = self
            .heap
            .get(entries_id.0 as usize)
            .map(|storage| {
                storage
                    .properties
                    .iter()
                    .map(|(repr, value)| (repr.to_string(), value.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let mut pairs = Vec::with_capacity(entries.len());
        for (repr, value) in entries {
            let pair =
                self.alloc_array_from_values(&[Self::collection_key_from_repr(&repr), value])?;
            pairs.push(Value::Object(pair));
        }
        Ok(Some(pairs))
    }

    /// The receiver's collection storage, gated on its private brand. Map,
    /// Set and FinalizationRegistry never consult guest properties for storage.
    /// WeakMap/WeakSet use the private weak side table instead of heap storage.
    pub(super) fn collection_storage_id(
        &self,
        obj_id: ObjectId,
        type_tag: &str,
    ) -> Option<ObjectId> {
        let obj = self.heap.get(obj_id.0 as usize)?;
        if obj.brand() != Some(type_tag) {
            return None;
        }
        match type_tag {
            "Map" | "Set" | "FinalizationRegistry" => obj.collection_storage(),
            _ => None,
        }
    }

    /// Publish a private collection backing edge after charging its allocation.
    /// A collection's integrity level governs its ordinary properties only.
    pub(super) fn set_collection_storage(
        &mut self,
        obj_id: ObjectId,
        storage_id: ObjectId,
    ) -> Result<(), InterpreterError> {
        let object = self
            .heap
            .get(obj_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: obj_id.0 })?;
        if !matches!(object.brand(), Some("Map" | "Set" | "FinalizationRegistry")) {
            return Err(InterpreterError::TypeError {
                expected: "collection receiver for private backing storage".to_string(),
                got: "object".to_string(),
            });
        }
        let previous_bytes = object
            .collection_storage()
            .map_or(0, |_| std::mem::size_of::<ObjectId>() as u64);
        if self.heap.get(storage_id.0 as usize).is_none() {
            return Err(InterpreterError::ObjectNotFound { id: storage_id.0 });
        }
        self.apply_memory_component_delta(previous_bytes, std::mem::size_of::<ObjectId>() as u64)?;
        self.mutate_heap(|heap| {
            heap[obj_id.0 as usize].set_collection_storage(storage_id);
        });
        self.gc_write_barrier(obj_id);
        Ok(())
    }

    pub(super) fn collection_size(&self, obj_id: ObjectId, type_tag: &str) -> Option<usize> {
        self.collection_storage_id(obj_id, type_tag)
            .and_then(|storage| self.heap.get(storage.0 as usize))
            .map(|storage| storage.properties.len())
    }

    /// ES2020 23.1.3 / 23.2.3: every Map and Set method requires a receiver
    /// with the matching [[MapData]] / [[SetData]] slot and throws a TypeError
    /// otherwise. `has`/`get`/`delete`/`clear` used to answer `false` or
    /// `undefined` for any other receiver, and `set`/`add` silently did
    /// nothing on a plain object.
    pub(super) fn collection_receiver(
        &self,
        receiver: &Value,
        type_tag: &str,
        method: &str,
    ) -> Result<ObjectId, InterpreterError> {
        match receiver {
            Value::Object(id) if self.collection_storage_id(*id, type_tag).is_some() => Ok(*id),
            other => Err(InterpreterError::TypeError {
                expected: format!("{type_tag} receiver for {type_tag}.prototype.{method}"),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// The presence test distinguishes a stored undefined from a miss.
    /// Keep a computed insertion separate from an ordinary set until after
    /// the callback, since a hit has no mutation and a throw leaves only
    /// the callback's own effects. No guest has/get/set property participates.
    pub(super) fn get_or_insert_builtin(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        receiver: Value,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        use BuiltinFunctionKind as Kind;
        let weak = matches!(
            builtin.kind,
            Kind::WeakMapGetOrInsert | Kind::WeakMapGetOrInsertComputed
        );
        let computed = matches!(
            builtin.kind,
            Kind::MapGetOrInsertComputed | Kind::WeakMapGetOrInsertComputed
        );
        let id = if weak {
            self.validate_weak_collection_receiver(&receiver, "WeakMap")?
        } else {
            self.collection_receiver(&receiver, "Map", builtin.display_name())?
        };
        let key = Self::collection_canonical_member(self.arg_or_undefined(args, 0)?);
        let initializer = self.arg_or_undefined(args, 1)?;
        if computed && !initializer.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable getOrInsertComputed initializer".into(),
                got: initializer.type_name().into(),
            });
        }
        self.observe_collection_state_label(id)?;
        let existing = if weak {
            if !self.can_be_held_weakly(&key) {
                return Err(InterpreterError::TypeError {
                    expected: "object or non-registered symbol WeakMap key".into(),
                    got: key.type_name().into(),
                });
            }
            // A failed callback must not create backing objects for an
            // unseen function, promise or iterator key.
            self.weak_collection_key(Some(module), &key, false)?
                .and_then(|identity| self.weakmap_storage.get(&id)?.get_key(identity).cloned())
        } else {
            self.collection_lookup(id, "Map", &key)
        };
        if let Some(value) = existing {
            return Ok(value);
        }
        let value = if computed {
            let context = self.json_parse_context_label()?;
            let (value, label) =
                self.with_gc_nested_request(vec![receiver, key.clone()], |core| {
                    core.invoke_inline_method_call_with_argument_label(
                        Some(module),
                        initializer,
                        Value::Undefined,
                        [key.clone()],
                        Some(context),
                    )
                })?;
            self.json_observe_label(label)?;
            // A reentrant mutation can strengthen the owner label and
            // change the insertion position. Never retain a slot or an
            // entry borrow from before the call.
            self.observe_collection_state_label(id)?;
            value
        } else {
            initializer
        };
        let label = self.json_parse_context_label()?;
        if label != Label::Public {
            self.join_object_mutation_label(id, &label)?;
        }
        if weak {
            let identity = self
                .weak_collection_key(Some(module), &key, true)?
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "weak key identity".into(),
                    got: key.type_name().into(),
                })?;
            self.set_weakmap_entry(id, identity, value.clone())?;
        } else {
            self.map_collection_set(id, key, value.clone())?;
        }
        Ok(value)
    }

    pub(super) fn map_collection_set(
        &mut self,
        map_id: ObjectId,
        key: Value,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        if let Some(entries_id) = self.collection_storage_id(map_id, "Map") {
            let repr = Self::collection_key_repr(&key);
            self.set_collection_entry(entries_id, repr, value)?;
        }
        Ok(Value::Object(map_id))
    }

    /// A new empty Map: the object and its entry storage.
    pub(super) fn alloc_empty_map(&mut self) -> Result<(ObjectId, ObjectId), InterpreterError> {
        let prototype = self.ensure_builtin_prototype("Map")?;
        let map_id = self.alloc_object_with_prototype(Some(prototype))?;
        let entries_id = self.alloc_object_with_prototype(None)?;
        self.set_object_brand(map_id, "Map")?;
        self.set_collection_storage(map_id, entries_id)?;
        Ok((map_id, entries_id))
    }

    /// ES2024 Object.groupBy / Map.groupBy (GroupBy, 7.3.35): the values of
    /// `items` (iterated like Array.from's source; undefined and null throw)
    /// grouped by `callbackfn(value, index)`, in first-seen order of the
    /// keys. Object.groupBy keys by ToPropertyKey into a null-prototype
    /// object of arrays; Map.groupBy keys by SameValueZero into a Map of
    /// arrays. Each callback and key conversion runs before the next step.
    pub(super) fn group_by_builtin(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        into_map: bool,
    ) -> Result<Value, InterpreterError> {
        let items = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let callback = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        if matches!(items, Value::Undefined | Value::Null) {
            return Err(InterpreterError::type_error(if into_map {
                "Map.groupBy called on null or undefined"
            } else {
                "Object.groupBy called on null or undefined"
            }));
        }
        if !callback.is_callable() {
            return Err(InterpreterError::type_error(format!(
                "{} is not a function",
                self.value_in_message(module, &callback)
            )));
        }
        self.scoped_conversion(|core| {
            let context = core.join_arg_range_label(args)?;
            core.json_observe_label(context)?;
            let outcome = core.group_by_iterable(module, items, callback, into_map);
            core.observe_scoped_callback_result()?;
            match outcome {
                Err(error) if Self::js_catchable_error_name(&error).is_some() => {
                    Err(core.scoped_native_error(&error)?)
                }
                Err(error @ InterpreterError::UncaughtException { .. }) => {
                    let label = core.json_parse_context_label()?;
                    core.join_pending_exception_label(&label)?;
                    Err(error)
                }
                other => other,
            }
        })
    }

    fn group_by_iterable(
        &mut self,
        module: Option<&Ir3Module>,
        items: Value,
        callback: Value,
        into_map: bool,
    ) -> Result<Value, InterpreterError> {
        let iterator = if let Some(module) = module {
            let symbol = RuntimePropertyKey::Symbol(WellKnownSymbol::Iterator.id());
            let mut method = self.iterator_protocol_method(module, items.clone(), &symbol)?;
            self.observe_scoped_callback_result()?;
            // String iteration is virtual until its prototype method is
            // materialized. Preserve a replacement or explicit nullish value.
            if method.is_none() && matches!(items, Value::Str(_)) {
                let prototype = self.ensure_builtin_prototype("String")?;
                if !self.array_from_has_explicit_iterator(prototype)?
                    && !self.canonical_virtual_property_deleted("String", &symbol)
                {
                    method = Some(Value::BuiltinFunction(BuiltinFunction::string_iterator()));
                }
            }
            if let Some(method) = method {
                let context = self.json_parse_context_label()?;
                let (receiver, label) = self.invoke_inline_method_call_with_argument_label(
                    Some(module),
                    method,
                    items.clone(),
                    Vec::new(),
                    Some(context),
                )?;
                self.json_observe_label(label)?;
                let init = self.prepare_custom_iterator_result(module, receiver)?;
                self.init_iterator_from_state(items, init, IterationKind::ForOf)?
            } else if let Value::Object(object) = &items
                && ["Set", "Map"].iter().any(|kind| {
                    self.collection_storage_id(*object, kind).is_some()
                        && self.collection_iterates_intrinsically(*object, kind)
                })
            {
                // Native collections can have an implicit iterator. Its live
                // cursor observes insertions and deletions by the callback.
                self.init_for_of_iterator(Some(module), items)?
            } else {
                return Err(InterpreterError::not_iterable(&items));
            }
        } else {
            self.init_for_of_iterator(None, items)?
        };
        self.observe_scoped_callback_result()?;
        let (result, storage) = if into_map {
            self.alloc_empty_map()?
        } else {
            let object = self.alloc_object_with_prototype(None)?;
            self.store_prototype_link(object, None);
            (object, object)
        };
        let mut index = 0_i64;
        loop {
            self.json_charge_work()?;
            if index == 9_007_199_254_740_991 {
                let error = InterpreterError::TypeError {
                    expected: "groupBy index below the safe-integer limit".to_string(),
                    got: index.to_string(),
                };
                return self.array_from_close_after_error(module, iterator, error);
            }
            let element = self
                .with_gc_nested_request(vec![Value::Object(result), iterator.clone()], |core| {
                    core.advance_for_of_iterator(module, iterator.clone())
                })?;
            self.observe_scoped_callback_result()?;
            let Some(element) = element else {
                return Ok(Value::Object(result));
            };
            let grouped = self.with_gc_nested_request(
                vec![Value::Object(result), iterator.clone(), element.clone()],
                |core| {
                    core.json_observe_reachable_value(&element)?;
                    let context = core.json_parse_context_label()?;
                    let (key, label) = core.invoke_inline_method_call_with_argument_label(
                        module,
                        callback.clone(),
                        Value::Undefined,
                        vec![element.clone(), Value::Int(index)],
                        Some(context),
                    )?;
                    core.json_observe_label(label)?;
                    let key = if into_map {
                        RuntimePropertyKey::String(JsString::from(Self::collection_key_repr(&key)))
                    } else {
                        let key = core.coerce_runtime_property_key(module, key)?;
                        core.observe_scoped_callback_result()?;
                        core.executable_property_key_from_value(&key)
                    };
                    core.append_group_member(storage, key, element, into_map)
                },
            );
            if let Err(error) = grouped {
                return self.array_from_close_after_error(module, iterator, error);
            }
            index += 1;
        }
    }

    /// Both result kinds already own indexed, insertion-ordered storage.
    /// The group arrays remain private while callbacks run. Lookups require
    /// no scan of previous groups and never consult a guest prototype.
    fn append_group_member(
        &mut self,
        storage: ObjectId,
        key: RuntimePropertyKey,
        element: Value,
        into_map: bool,
    ) -> Result<(), InterpreterError> {
        let array = match self.heap[storage.0 as usize].own_runtime_property_value(&key) {
            Some(Value::Object(array)) => array,
            _ => {
                let array = self.alloc_array_with_length(0)?;
                if into_map && let Some(repr) = key.as_str() {
                    self.set_collection_entry(storage, repr.to_owned(), Value::Object(array))?;
                } else {
                    self.set_object_runtime_property(storage, key, Value::Object(array))?;
                }
                array
            }
        };
        let index = self.array_like_length(array)?;
        let length =
            u32::try_from(index.saturating_add(1)).map_err(|_| InterpreterError::RangeError {
                message: "Invalid array length".to_string(),
            })?;
        self.json_store_parsed_property(array, JsString::from(index.to_string()), element)?;
        self.json_finalize_array_len(array, length)
    }

    pub(super) fn set_collection_add(
        &mut self,
        set_id: ObjectId,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        let value = Self::collection_canonical_member(value);
        if let Some(values_id) = self.collection_storage_id(set_id, "Set") {
            let repr = Self::collection_key_repr(&value);
            self.set_collection_entry(values_id, repr, value)?;
        }
        Ok(Value::Object(set_id))
    }

    fn collection_lookup(&self, obj_id: ObjectId, type_tag: &str, key: &Value) -> Option<Value> {
        let storage_id = self.collection_storage_id(obj_id, type_tag)?;
        let storage = self.heap.get(storage_id.0 as usize)?;
        storage
            .properties
            .get_value(&Self::collection_key_repr(key))
    }

    pub(super) fn collection_get(&self, obj_id: ObjectId, type_tag: &str, key: &Value) -> Value {
        self.collection_lookup(obj_id, type_tag, key)
            .unwrap_or(Value::Undefined)
    }

    /// A public reference or cached method cannot erase the provenance of a
    /// collection's private entries. Observe the owner before reading either a
    /// value or membership, including absent keys and exhausted iterators.
    pub(super) fn observe_collection_state_label(
        &mut self,
        collection_id: ObjectId,
    ) -> Result<(), InterpreterError> {
        let Some(label) = self.object_mutation_labels.get(&collection_id) else {
            return Ok(());
        };
        let label = self.clone_dominant_label_with_temporary_budget(
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
            label,
            0,
        )?;
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()
    }

    pub(super) fn collection_has(&self, obj_id: ObjectId, type_tag: &str, key: &Value) -> bool {
        self.collection_storage_id(obj_id, type_tag)
            .and_then(|sid| self.heap.get(sid.0 as usize))
            .map(|storage| {
                storage
                    .properties
                    .contains_key(&Self::collection_key_repr(key))
            })
            .unwrap_or(false)
    }

    pub(super) fn collection_delete(
        &mut self,
        obj_id: ObjectId,
        type_tag: &str,
        key: &Value,
    ) -> Result<bool, InterpreterError> {
        let Some(storage_id) = self.collection_storage_id(obj_id, type_tag) else {
            return Ok(false);
        };
        let repr = Self::collection_key_repr(key);
        // Live iterators and forEach walks past the removed entry move back
        // (bd-9vouw.131). A forEach walk has no iterator: counting only
        // iterators skipped the entry after one its callback deleted
        // (bd-9vouw.314).
        let tracked = self.collection_iterators.contains_key(&storage_id)
            || self
                .collection_for_each_cursors
                .iter()
                .any(|(cursor_storage, _)| *cursor_storage == storage_id);
        let position = tracked
            .then(|| {
                self.heap
                    .get(storage_id.0 as usize)
                    .and_then(|storage| storage.properties.insertion_key_position(&repr))
            })
            .flatten();
        let removed = self.remove_object_property(storage_id, &repr)?;
        if removed && let Some(position) = position {
            self.collection_entry_removed(storage_id, position);
        }
        Ok(removed)
    }

    /// `Map.prototype.clear` / `Set.prototype.clear` (bd-juodx): empties the
    /// internal storage object and resets `size` to 0; returns `undefined`. The
    /// storage object holds only entries, so clearing all its properties is
    /// exactly the contents reset.
    pub(super) fn collection_clear(
        &mut self,
        obj_id: ObjectId,
        type_tag: &str,
    ) -> Result<Value, InterpreterError> {
        if let Some(storage_id) = self.collection_storage_id(obj_id, type_tag) {
            self.clear_object_properties(storage_id)?;
            self.collection_storage_cleared(storage_id);
        }
        Ok(Value::Undefined)
    }

    /// Walk the prototype chain to find a property descriptor.
    /// Unlike getOwnPropertyDescriptor, this traverses the entire prototype chain.
    pub(super) fn prototype_chain_get_property_descriptor(
        &mut self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        self.validate_executable_property_key(key)?;
        let mut current = Some(object_id);
        let mut depth = 0u32;
        let mut visited = ChainGuard::default();

        while let Some(id) = current {
            if depth >= MAX_PROTOTYPE_CHAIN_DEPTH || !visited.insert(id) {
                match self.config.witness_mode {
                    crate::deterministic_replay::WitnessMode::BoundaryOnly => {}
                    crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                        self.nondeterminism_trace
                            .deterministic_witness
                            .fold_compact_tuple(
                                super::shape_ic::COMPACT_TAG_DESCRIPTOR_CHAIN_LIMIT,
                                id.0,
                                super::shape_ic::compact_runtime_property_key_word(key),
                                depth.min(u16::MAX as u32) as u16,
                            );
                    }
                    crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
                    | crate::deterministic_replay::WitnessMode::ComposableV1 => {
                        // Deterministic decision: fold, don't record (bd-9vouw.18).
                        self.nondeterminism_trace.witness_full_payload(
                            self.config.witness_mode,
                            NondeterminismSource::PropertyResolution,
                            format!(
                                "descriptor_chain_limit_reached:key={},depth={}",
                                key.diagnostic(),
                                depth
                            )
                            .as_bytes(),
                        );
                    }
                }
                return Ok(Value::Undefined);
            }

            let (descriptor_source, next_prototype) = {
                let object = self
                    .heap
                    .get(id.0 as usize)
                    .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
                let visible = match key {
                    RuntimePropertyKey::String(key) => self.own_runtime_property_visible(id, key),
                    RuntimePropertyKey::Symbol(_) => true,
                };
                (
                    visible
                        .then(|| object.own_runtime_property_value(key))
                        .flatten(),
                    object.prototype,
                )
            };

            if descriptor_source.is_some() {
                let descriptor = self.own_property_descriptor_value(id, key)?;

                match self.config.witness_mode {
                    crate::deterministic_replay::WitnessMode::BoundaryOnly => {}
                    crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                        self.nondeterminism_trace
                            .deterministic_witness
                            .fold_compact_tuple(
                                super::shape_ic::COMPACT_TAG_DESCRIPTOR_FOUND,
                                id.0,
                                super::shape_ic::compact_runtime_property_key_word(key),
                                depth.min(u16::MAX as u32) as u16,
                            );
                    }
                    crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
                    | crate::deterministic_replay::WitnessMode::ComposableV1 => {
                        // Deterministic decision: fold, don't record (bd-9vouw.18).
                        self.nondeterminism_trace.witness_full_payload(
                            self.config.witness_mode,
                            NondeterminismSource::PropertyResolution,
                            format!(
                                "descriptor_found:key={},object_id={},depth={}",
                                key.diagnostic(),
                                id.0,
                                depth
                            )
                            .as_bytes(),
                        );
                    }
                }

                return Ok(descriptor);
            }

            current = next_prototype;
            depth += 1;
        }

        match self.config.witness_mode {
            crate::deterministic_replay::WitnessMode::BoundaryOnly => {}
            crate::deterministic_replay::WitnessMode::CompactDiagnosticTuple => {
                self.nondeterminism_trace
                    .deterministic_witness
                    .fold_compact_tuple(
                        super::shape_ic::COMPACT_TAG_DESCRIPTOR_NOT_FOUND,
                        object_id.0,
                        super::shape_ic::compact_runtime_property_key_word(key),
                        depth.min(u16::MAX as u32) as u16,
                    );
            }
            crate::deterministic_replay::WitnessMode::CanonicalPropertyResolution
            | crate::deterministic_replay::WitnessMode::ComposableV1 => {
                // Deterministic decision: fold, don't record (bd-9vouw.18).
                self.nondeterminism_trace.witness_full_payload(
                    self.config.witness_mode,
                    NondeterminismSource::PropertyResolution,
                    format!(
                        "descriptor_not_found:key={},final_depth={}",
                        key.diagnostic(),
                        depth
                    )
                    .as_bytes(),
                );
            }
        }
        Ok(Value::Undefined)
    }

    /// ES2020 19.1.2.3.1 ObjectDefineProperties, shared by
    /// `Object.defineProperties` and `Object.create`: every enumerable own
    /// descriptor is read and validated before any property is defined,
    /// honoring Proxy `ownKeys`, `getOwnPropertyDescriptor`, `get`, and
    /// `defineProperty` traps (bd-9vouw.147) for both String and Symbol keys.
    pub(super) fn object_define_properties(
        &mut self,
        module: Option<&Ir3Module>,
        target_id: ObjectId,
        properties_arg: Value,
        caller: &str,
    ) -> Result<(), InterpreterError> {
        let properties_id = match &properties_arg {
            Value::Undefined | Value::Null => {
                return Err(InterpreterError::TypeError {
                    expected: format!("object-coercible {caller} properties"),
                    got: properties_arg.type_name().to_string(),
                });
            }
            // ToObject(string) has an enumerable own index property per
            // code unit, a string, which ToPropertyDescriptor rejects
            // (bd-9vouw.235); the other primitives have no enumerable own
            // keys to define.
            Value::Str(text) if text.utf16_len() > 0 => {
                let first: String = text.as_utf8_projection().chars().take(1).collect();
                return Err(InterpreterError::type_error(format!(
                    "Property description must be an object: {first}"
                )));
            }
            _ => match self.own_property_holder(module, &properties_arg, true)? {
                Some(properties_id) => properties_id,
                None => return Ok(()),
            },
        };
        // Guest traps may run while native locals hold pending descriptors:
        // defer nested GC until this returns.
        self.gc_nested_request = None;
        let prior_pending = self.take_pending_hostcall_result_label();
        let mut props_structural_label = self.stream_state_label(properties_id);
        if let Some(storage) = self.binary_storage_label_ref(properties_id) {
            props_structural_label = props_structural_label.join(storage);
        }
        if let Some(ctx) = self.active_execution_context_label() {
            props_structural_label = props_structural_label.join(ctx);
        }
        let mut error_observed = props_structural_label.clone();
        let outcome: Result<(), InterpreterError> = (|| {
            let keys = self.proxy_aware_own_property_keys(module, properties_id, 0)?;
            if let Some(keys_label) = self.take_pending_hostcall_result_label() {
                props_structural_label = props_structural_label.join(&keys_label);
                error_observed = error_observed.join(&keys_label);
            }
            let mut definitions = Vec::with_capacity(keys.len());
            for key_value in keys {
                let prop_name = self.executable_property_key_from_value(&key_value);
                self.clear_pending_hostcall_result_label();
                let prop_desc =
                    self.proxy_target_descriptor_fields(module, properties_id, &prop_name, 0)?;
                let mut entry_label = props_structural_label.clone();
                if let Some(desc_trap_label) = self.take_pending_hostcall_result_label() {
                    entry_label = entry_label.join(&desc_trap_label);
                }
                error_observed = error_observed.join(&entry_label);
                if prop_desc.is_some_and(|fields| fields.enumerable == Some(true)) {
                    entry_label =
                        entry_label.join(&self.runtime_property_label(properties_id, &prop_name));
                    error_observed = error_observed.join(&entry_label);
                    self.clear_pending_hostcall_result_label();
                    let descriptor_val = self.proxy_aware_get_runtime_property(
                        module,
                        properties_id,
                        &prop_name,
                        properties_arg.clone(),
                        0,
                    )?;
                    if let Some(get_label) = self.take_pending_hostcall_result_label() {
                        entry_label = entry_label.join(&get_label);
                        error_observed = error_observed.join(&get_label);
                    }
                    let (descriptor, desc_structural_label, desc_value_label) =
                        self.read_property_descriptor_with_split_labels(module, &descriptor_val)?;
                    let entry_structural_label = entry_label.join(&desc_structural_label);
                    let entry_property_label = entry_structural_label.join(&desc_value_label);
                    error_observed = error_observed.join(&entry_property_label);
                    definitions.push((
                        prop_name,
                        descriptor,
                        entry_structural_label,
                        entry_property_label,
                    ));
                }
            }
            for (prop_name, mut descriptor, mut entry_structural_label, mut entry_property_label) in
                definitions
            {
                error_observed = error_observed
                    .join(&self.stream_state_label(target_id))
                    .join(&self.runtime_property_label(target_id, &prop_name))
                    .join(&entry_property_label);
                // ArraySetLength converts a `length` value as defineProperty
                // does (bd-9vouw.338).
                if prop_name.as_str() == Some("length")
                    && self
                        .heap
                        .get(target_id.0 as usize)
                        .is_some_and(|object| object.is_array)
                    && let Some(value) = descriptor.value.take()
                {
                    self.clear_pending_hostcall_result_label();
                    let coerced = self.array_length_definition_value(module, value)?;
                    if let Some(len_label) = self.take_pending_hostcall_result_label() {
                        entry_structural_label = entry_structural_label.join(&len_label);
                        entry_property_label = entry_property_label.join(&len_label);
                        error_observed = error_observed.join(&len_label);
                    }
                    descriptor.value = Some(coerced);
                }
                self.clear_pending_hostcall_result_label();
                self.raise_for_definition(
                    target_id,
                    &prop_name,
                    &entry_structural_label,
                    &entry_property_label,
                )?;
                let defined = prop_name.clone();
                if !self.proxy_aware_define_own_property_with_label(
                    module,
                    target_id,
                    prop_name,
                    descriptor,
                    &entry_property_label,
                    0,
                )? {
                    return Err(self.refused_definition(target_id, &defined));
                }
                if let Some(define_label) = self.take_pending_hostcall_result_label() {
                    props_structural_label = props_structural_label.join(&define_label);
                    error_observed = error_observed.join(&define_label);
                }
                if entry_structural_label != Label::Public {
                    self.join_object_mutation_label(target_id, &entry_structural_label)?;
                }
            }
            Ok(())
        })();
        match outcome {
            Ok(()) => {
                let restored = match prior_pending {
                    Some(prev) => prev.join(&props_structural_label),
                    None => props_structural_label,
                };
                if restored != Label::Public {
                    self.replace_pending_hostcall_result_label(Some(restored))?;
                } else {
                    self.clear_pending_hostcall_result_label();
                }
                Ok(())
            }
            Err(err) => {
                let restored = match prior_pending {
                    Some(prev) => prev.join(&error_observed),
                    None => error_observed,
                };
                if restored != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(restored))?;
                    self.observe_scoped_callback_result()?;
                } else if self.pending_hostcall_result_label.is_some() {
                    self.observe_scoped_callback_result()?;
                }
                Err(err)
            }
        }
    }

    pub(super) fn read_object_argument(
        &self,
        args: RegRange,
        offset: u32,
        expected: &str,
    ) -> Result<ObjectId, InterpreterError> {
        if offset >= args.count {
            return Err(InterpreterError::TypeError {
                expected: expected.to_string(),
                got: "missing argument".to_string(),
            });
        }
        match self.read_reg(args.start + offset)? {
            Value::Object(object_id) => Ok(object_id),
            other => Err(InterpreterError::TypeError {
                expected: expected.to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    /// ProxyCreate's target (ES2020 9.5.14 step 1): any supported object.
    /// Runtime carriers use their authoritative property backing for internal
    /// methods while retaining the original value for trap arguments and GC.
    pub(super) fn read_proxy_target_argument(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
        expected: &str,
    ) -> Result<(ObjectId, Option<Value>), InterpreterError> {
        let target = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        if let Value::Object(object_id) = target {
            return Ok((object_id, None));
        }
        if target.is_object_like()
            && let Some(storage) = self.own_property_holder(module, &target, true)?
        {
            return Ok((storage, Some(target)));
        }
        Err(InterpreterError::TypeError {
            expected: expected.to_string(),
            got: target.type_name().to_string(),
        })
    }

    /// Retain the target's original identity independently of its property
    /// backing. Only a callable target gives the Proxy a [[Call]] method.
    pub(super) fn proxy_value(
        &mut self,
        proxy_id: ObjectId,
        original_target: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let Some(original_target) = original_target else {
            return Ok(Value::Object(proxy_id));
        };
        let callable = original_target.is_callable();
        // Keep the existing private slot name for record compatibility.
        self.set_object_property(
            proxy_id,
            PROXY_CALL_TARGET_SLOT.to_string(),
            original_target,
        )?;
        Ok(if callable {
            Self::callable_proxy_value(proxy_id)
        } else {
            Value::Object(proxy_id)
        })
    }

    /// The callable proxy value of a proxy record over a function.
    pub(super) fn callable_proxy_value(proxy_id: ObjectId) -> Value {
        Value::BuiltinFunction(BuiltinFunction {
            kind: BuiltinFunctionKind::CallableProxy,
            module_specifier: BuiltinModuleSpecifier::default(),
            iterator_handle: None,
            bound_object: Some(proxy_id.0),
        })
    }

    /// Whether `value` is a proxy over a function (bd-9vouw.132).
    pub(super) fn is_callable_proxy(value: &Value) -> bool {
        matches!(
            value,
            Value::BuiltinFunction(builtin) if builtin.kind == BuiltinFunctionKind::CallableProxy
        )
    }

    /// The proxy record of a callable proxy value.
    pub(super) fn callable_proxy_record_id(
        builtin: &BuiltinFunction,
    ) -> Result<ObjectId, InterpreterError> {
        builtin
            .bound_object
            .map(ObjectId)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "callable Proxy record".to_string(),
                got: "missing proxy object".to_string(),
            })
    }

    /// The original runtime carrier behind a Proxy's property backing.
    pub(super) fn proxy_original_target(&self, proxy_id: ObjectId) -> Option<Value> {
        self.heap
            .get(proxy_id.0 as usize)?
            .properties
            .get(PROXY_CALL_TARGET_SLOT)
            .cloned()
    }

    /// Callable-only operations must not classify a Promise, generator or
    /// iterator as a function merely because it has a retained target value.
    pub(super) fn proxy_call_target(&self, proxy_id: ObjectId) -> Option<Value> {
        self.proxy_original_target(proxy_id)
            .filter(Value::is_callable)
    }

    /// Every trap receives the original target, never its property backing.
    pub(super) fn proxy_trap_target(&self, proxy_id: ObjectId, target: ObjectId) -> Value {
        self.proxy_original_target(proxy_id)
            .unwrap_or(Value::Object(target))
    }

    pub(super) fn proxy_record(
        &self,
        object_id: ObjectId,
    ) -> Result<Option<(ObjectId, Value, bool)>, InterpreterError> {
        // Every property access asks; build the error only when it fails.
        let Some(object) = self.heap.get(object_id.0 as usize) else {
            return Err(InterpreterError::ObjectNotFound { id: object_id.0 });
        };
        if object.brand() != Some(PROXY_TYPE_TAG) {
            return Ok(None);
        }

        let target = match object.properties.get(PROXY_TARGET_SLOT) {
            Some(Value::Object(target)) => *target,
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "well-formed Proxy target slot".to_string(),
                    got: other.map_or("missing".to_string(), |value| value.type_name().to_string()),
                });
            }
        };
        let handler = match object.properties.get(PROXY_HANDLER_SLOT) {
            Some(handler) if handler.is_object_like() => handler.clone(),
            other => {
                return Err(InterpreterError::TypeError {
                    expected: "well-formed Proxy handler slot".to_string(),
                    got: other.map_or("missing".to_string(), |value| value.type_name().to_string()),
                });
            }
        };
        let revoked = matches!(
            object.properties.get(PROXY_REVOKED_SLOT),
            Some(Value::Bool(true))
        );
        Ok(Some((target, handler, revoked)))
    }

    /// The target and handler of a Proxy, on which `operation` (the name of a
    /// trap, or `IsArray`) runs next: a revoked Proxy refuses it.
    pub(super) fn active_proxy_record(
        &self,
        object_id: ObjectId,
        operation: &str,
    ) -> Result<Option<(ObjectId, Value)>, InterpreterError> {
        match self.proxy_record(object_id)? {
            Some((_target, _handler, true)) => Err(InterpreterError::type_error(format!(
                "Cannot perform '{operation}' on a proxy that has been revoked"
            ))),
            Some((target, handler, false)) => Ok(Some((target, handler))),
            None => Ok(None),
        }
    }

    pub(super) fn create_proxy_object(
        &mut self,
        target: ObjectId,
        handler: Value,
    ) -> Result<ObjectId, InterpreterError> {
        // ProxyCreate accepts every ECMAScript object as its handler. Keep
        // the original value, not its property backing: getters and traps
        // observe this identity, and creation must not read a revoked handler.
        if !handler.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "Proxy handler object".to_string(),
                got: handler.type_name().to_string(),
            });
        }
        let proxy_id = self.alloc_object_with_prototype(None)?;
        self.set_object_brand(proxy_id, PROXY_TYPE_TAG)?;
        self.set_object_property(
            proxy_id,
            PROXY_TARGET_SLOT.to_string(),
            Value::Object(target),
        )?;
        self.set_object_property(proxy_id, PROXY_HANDLER_SLOT.to_string(), handler)?;
        self.set_object_property(proxy_id, PROXY_REVOKED_SLOT.to_string(), Value::Bool(false))?;
        Ok(proxy_id)
    }

    pub(super) fn revoke_proxy_object(
        &mut self,
        proxy_id: ObjectId,
    ) -> Result<(), InterpreterError> {
        if self.proxy_record(proxy_id)?.is_none() {
            return Err(InterpreterError::TypeError {
                expected: "Proxy object".to_string(),
                got: "ordinary object".to_string(),
            });
        }
        self.set_object_property(proxy_id, PROXY_REVOKED_SLOT.to_string(), Value::Bool(true))
    }

    pub(super) fn proxy_trap_value(
        &mut self,
        module: Option<&Ir3Module>,
        handler: &Value,
        trap_name: &str,
    ) -> Result<Option<Value>, InterpreterError> {
        self.json_charge_work()?;
        let depth = self.proxy_trap_lookup_depth;
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::StackOverflow {
                depth: depth as usize,
                max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
            });
        }
        self.proxy_trap_lookup_depth = depth + 1;
        let result = self.proxy_trap_value_inner(module, handler, trap_name);
        self.proxy_trap_lookup_depth = depth;
        result
    }

    pub(super) fn proxy_trap_value_inner(
        &mut self,
        module: Option<&Ir3Module>,
        handler: &Value,
        trap_name: &str,
    ) -> Result<Option<Value>, InterpreterError> {
        let key = RuntimePropertyKey::String(JsString::from(trap_name));
        // The shared value-aware Get preserves callable/exotic receivers,
        // their separately stored prototype links, and selection provenance.
        let result = self.iterator_protocol_value_property(module, handler.clone(), &key);
        self.observe_scoped_callback_result()?;
        match result? {
            Value::Undefined | Value::Null => Ok(None),
            trap if trap.is_callable() => Ok(Some(trap)),
            other => Err(self.refused_trap(module, handler, trap_name, &other)),
        }
    }

    pub(super) fn invoke_proxy_trap(
        &mut self,
        module: Option<&Ir3Module>,
        handler: Value,
        trap_name: &str,
        arguments: Vec<Value>,
    ) -> Result<Option<Value>, InterpreterError> {
        let Some(trap) = self.proxy_trap_value(module, &handler, trap_name)? else {
            return Ok(None);
        };
        self.call_proxy_trap(module, handler, trap_name, trap, arguments)
            .map(Some)
    }

    /// Call a trap already read from the handler (with the handler as
    /// `this`), joining its result label into the pending hostcall result.
    pub(super) fn call_proxy_trap(
        &mut self,
        module: Option<&Ir3Module>,
        handler: Value,
        trap_name: &str,
        trap: Value,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        self.call_proxy_trap_with_argument_label(module, handler, trap_name, trap, arguments, None)
    }

    pub(super) fn call_proxy_trap_with_argument_label(
        &mut self,
        module: Option<&Ir3Module>,
        handler: Value,
        trap_name: &str,
        trap: Value,
        arguments: Vec<Value>,
        argument_label: Option<Label>,
    ) -> Result<Value, InterpreterError> {
        let module = module.ok_or_else(|| InterpreterError::TypeError {
            expected: format!("module-backed Proxy.{trap_name} trap dispatch"),
            got: "missing module context".to_string(),
        })?;
        let (value, label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            trap,
            handler,
            arguments,
            argument_label,
        )?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        Ok(value)
    }

    /// The live record of a callable proxy: its handler and function target
    /// (a revoked proxy is a TypeError).
    pub(super) fn callable_proxy_parts(
        &self,
        builtin: &BuiltinFunction,
        operation: &str,
    ) -> Result<(ObjectId, Value, Value), InterpreterError> {
        let proxy = Self::callable_proxy_record_id(builtin)?;
        let (_target, handler) = self.active_proxy_record(proxy, operation)?.ok_or_else(|| {
            InterpreterError::TypeError {
                expected: "callable Proxy record".to_string(),
                got: "ordinary object".to_string(),
            }
        })?;
        let function =
            self.proxy_call_target(proxy)
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "callable Proxy target".to_string(),
                    got: "missing target".to_string(),
                })?;
        Ok((proxy, handler, function))
    }

    /// ES2020 9.5.12 [[Call]] of a proxy over a function: the handler's
    /// `apply` trap with (target, thisArgument, CreateArrayFromList(args)),
    /// else a call of the target with the same `this` and arguments
    /// (bd-9vouw.132).
    pub(super) fn call_callable_proxy(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
    ) -> Result<Value, InterpreterError> {
        let (_proxy, handler, function) = self.callable_proxy_parts(builtin, "apply")?;
        let this_argument = receiver.unwrap_or(Value::Undefined);
        let mut arguments = Vec::with_capacity(args.count as usize);
        for index in 0..args.count {
            arguments.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        let label = self.join_arg_range_label(args)?;
        if let Some(trap) = self.proxy_trap_value(Some(module), &handler, "apply")? {
            let list = self.alloc_array_from_values(&arguments)?;
            return self.call_proxy_trap(
                Some(module),
                handler,
                "apply",
                trap,
                vec![function, this_argument, Value::Object(list)],
            );
        }
        self.preflight_inline_method_call_with_argument_label(
            Some(module),
            &function,
            arguments.len(),
            Some(&label),
        )?;
        let (result, result_label) = self
            .invoke_inline_method_call_with_argument_label_preflighted(
                Some(module),
                function,
                this_argument,
                arguments,
                Some(label),
            )?;
        self.replace_pending_hostcall_result_label(Some(result_label))?;
        Ok(result)
    }

    /// ES2020 9.5.13 [[Construct]] of a proxy over a function: the target
    /// must be a constructor; the handler's `construct` trap gets (target,
    /// CreateArrayFromList(args), newTarget) and must return an object, else
    /// the target is constructed with the same newTarget. Only bound
    /// functions substitute their target for a matching newTarget; a proxy
    /// must retain its identity and observable `prototype` lookup.
    pub(super) fn construct_callable_proxy(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        callee_label: &Label,
        new_target: (Value, Label),
    ) -> Result<(Value, Label), InterpreterError> {
        let (new_target, new_target_label) = new_target;
        let (_proxy, handler, function) = self.callable_proxy_parts(builtin, "construct")?;
        if !self.is_constructible_value(&function) {
            return Err(InterpreterError::TypeError {
                expected: "Proxy with a constructor target".to_string(),
                got: format!("{} is not a constructor", function.type_name()),
            });
        }
        let mut arguments = Vec::with_capacity(args.count as usize);
        for index in 0..args.count {
            arguments.push(self.builtin_arg(args, index)?.unwrap_or(Value::Undefined));
        }
        let label = self.join_arg_range_label(args)?;
        if let Some(trap) = self.proxy_trap_value(Some(module), &handler, "construct")? {
            let list = self.alloc_array_from_values(&arguments)?;
            self.join_object_mutation_label(list, &label)?;
            let context_label = self.join_owned_label_with_temporary_budget(label, callee_label)?;
            let context_label =
                self.join_owned_label_with_temporary_budget(context_label, &new_target_label)?;
            let result = self.call_proxy_trap_with_argument_label(
                Some(module),
                handler,
                "construct",
                trap,
                vec![function, Value::Object(list), new_target],
                Some(context_label.clone()),
            )?;
            if !result.is_object_like() {
                return Err(InterpreterError::type_error(format!(
                    "'construct' on proxy: trap returned non-object ('{}')",
                    self.value_in_message(Some(module), &result)
                )));
            }
            let result_label = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(&context_label);
            return Ok((result, result_label));
        }
        let (value, result_label) = self.invoke_inline_construct_with_labels(
            Some(module),
            function,
            arguments,
            Some(IsolatedCallLabels {
                receiver: callee_label.clone(),
                arguments: IsolatedArgumentLabels::Uniform(label.clone()),
            }),
            Some((new_target, new_target_label)),
        )?;
        Ok((value, result_label.join(&label)))
    }

    pub(super) fn proxy_aware_get_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &str,
        receiver: Value,
        depth: u32,
    ) -> Result<Value, InterpreterError> {
        self.proxy_aware_get_runtime_property(
            module,
            object_id,
            &RuntimePropertyKey::String(JsString::from(key)),
            receiver,
            depth,
        )
    }

    pub(super) fn proxy_aware_get_runtime_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        receiver: Value,
        depth: u32,
    ) -> Result<Value, InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded Proxy get recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        if self.is_import_meta_object(object_id)? {
            let Some(key) = key.as_str() else {
                return Err(InterpreterError::TypeError {
                    expected:
                        "well-formed import.meta contract field (url, dirname, filename, resolve)"
                            .to_string(),
                    got: key.diagnostic(),
                });
            };
            if key != "resolve" {
                return self.import_meta_property_value(object_id, key);
            }
            // The callable is an ordinary own property. Honor replacements,
            // accessors and deletion through the same path as computed reads.
            self.record_import_meta_contract_access(key, true);
        }
        let Some((target, handler)) = self.active_proxy_record(object_id, "get")? else {
            self.observe_scoped_property_selection(object_id, key)?;
            return self.prototype_chain_get_with_receiver_runtime_at_depth(
                module, object_id, key, receiver, depth,
            );
        };

        if let Some(value) = self.invoke_proxy_trap(
            module,
            handler,
            "get",
            vec![
                self.proxy_trap_target(object_id, target),
                key.value(),
                receiver.clone(),
            ],
        )? {
            self.validate_proxy_get_trap_result(module, target, key, &value, depth + 1)?;
            return Ok(value);
        }

        // Without a trap a callable proxy reads its function target (whose
        // `call`, `prototype`, ... are not on its property storage).
        if let Some(module) = module
            && let Some(function) = self.proxy_call_target(object_id)
        {
            return self.get_v_with_receiver(module, &function, key, receiver, depth + 1);
        }
        self.observe_native_state(target, key)?;
        self.proxy_aware_get_runtime_property(module, target, key, receiver, depth + 1)
    }

    #[cfg(test)]
    pub(super) fn proxy_aware_set_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &str,
        value: Value,
        receiver: Value,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.proxy_aware_set_runtime_property(
            module,
            object_id,
            &RuntimePropertyKey::String(JsString::from(key)),
            value,
            receiver,
            depth,
        )
    }

    /// ES2020 9.4.2.4 ArraySetLength steps 16-17 for an array `length`
    /// write: elements are deleted from the end and the deletion stops at
    /// the first one that cannot be deleted (a non-configurable element), so
    /// `length` stays one past it and the write reports failure (bd-9vouw.197).
    /// `Some(kept length)` when such an element sits at or above the new
    /// length, `None` otherwise (and for anything but an array's `length`).
    pub(super) fn array_length_kept_by_nonconfigurable(
        &self,
        array_id: ObjectId,
        key: &RuntimePropertyKey,
        value: &Value,
    ) -> Result<Option<i64>, InterpreterError> {
        let Some(object) = self.heap.get(array_id.0 as usize) else {
            return Err(InterpreterError::ObjectNotFound { id: array_id.0 });
        };
        if !object.is_array || key.as_str() != Some("length") {
            return Ok(None);
        }
        let new_length = Self::normalize_array_length_assignment(value)?;
        // Only an explicit attribute entry makes an element non-configurable
        // (a frozen array never reaches here), so the scan is over that map,
        // not over every element.
        let blocking = object.property_attributes().and_then(|attributes| {
            attributes
                .iter()
                .filter(|(_, attributes)| !attributes.configurable)
                .filter_map(|(candidate, _)| {
                    let name = candidate.as_str()?;
                    let index = Self::canonical_array_index_key(name)?;
                    (i64::from(index) >= new_length && object.properties.get(name).is_some())
                        .then_some(index)
                })
                .max()
        });
        Ok(blocking.map(|index| i64::from(index) + 1))
    }

    /// Module namespaces retain writable data descriptors for ESM
    /// reflection, but their exotic [[Set]] and [[DefineOwnProperty]] methods
    /// do not let guests replace exports. Authenticate the heap identity
    /// against the private runtime records; a forged @@toStringTag is not a
    /// namespace. The tag check keeps ordinary property stores on their fast
    /// path. Source modules and native providers use the same exotic methods.
    pub(super) fn is_module_namespace(&self, object_id: ObjectId) -> bool {
        self.module_namespace_record(object_id).is_some()
    }

    fn module_namespace_record(&self, object_id: ObjectId) -> Option<&ModuleRuntimeRecord> {
        let tag = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        if !matches!(
            self.heap.get(object_id.0 as usize)
                .and_then(|object| object.own_runtime_property_value(&tag)),
            Some(Value::Str(value)) if value.as_str() == Some("Module")
        ) {
            return None;
        }
        self.module_state.modules.values().find(|record| {
            record.namespace_object == object_id || record.require_namespace() == Some(object_id)
        })
    }

    /// Only linked source modules have a closed set of declarations. A
    /// CommonJS projection or a native provider still owns its own keys.
    fn linked_namespace(&self, id: ObjectId) -> Option<&ModuleRuntimeRecord> {
        let object = self.heap.get(id.0 as usize)?;
        if !object.is_non_extensible || object.prototype.is_some() {
            return None;
        }
        self.module_namespace_record(id).filter(|record| {
            record.linkage_complete
                && !record.linkage_opaque
                && record.cjs_module_object.is_none()
                && record.compiled_module.is_some()
        })
    }

    /// A declaration exists before its first publication. Test membership
    /// independently of the value: an actual export of undefined is ready.
    pub(super) fn pending_namespace_export(&self, id: ObjectId, name: &JsString) -> bool {
        self.linked_namespace(id).is_some_and(|record| {
            !record.exports.contains_key(name)
                && (record.local_export_bindings.contains_key(name)
                    || record.star_exports.get(name) == Some(&StarExportOrigin::Provided))
        })
    }

    pub(super) fn check_namespace_descriptor(
        &self,
        id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Result<(), InterpreterError> {
        if let Some(name) = key.string()
            && self.pending_namespace_export(id, name)
        {
            return Err(InterpreterError::UninitializedBinding {
                name: name.to_string(),
            });
        }
        Ok(())
    }

    /// Module namespace [[OwnPropertyKeys]] returns *names* without reading
    /// values, in UTF-16 order even for array-index spellings. Readiness is
    /// checked by the subsequent descriptor or value operation.
    pub(super) fn linked_namespace_names(
        &self,
        id: ObjectId,
        read_descriptors: bool,
    ) -> Result<Option<Vec<JsString>>, InterpreterError> {
        let Some(record) = self.linked_namespace(id) else {
            return Ok(None);
        };
        // The synthetic CommonJS marker belongs only to its facade. It
        // must never become an ESM binding visible through import or export *.
        let marker = (record.require_namespace() == Some(id)).then(|| JsString::from("__esModule"));
        let names = record.exports.keys().chain(marker.iter()).chain(
            record
                .local_export_bindings
                .keys()
                .chain(record.star_exports.iter().filter_map(|(name, origin)| {
                    (*origin == StarExportOrigin::Provided).then_some(name)
                }))
                .filter(|name| !record.exports.contains_key(*name)),
        );
        let bytes = names.clone().fold(0u64, |total, name| {
            total
                .saturating_add(std::mem::size_of::<JsString>() as u64)
                .saturating_add(Self::estimate_js_string_bytes(name))
        });
        self.check_temporary_memory_budget(bytes)?;
        let mut names: Vec<_> = names.cloned().collect();
        names.sort_unstable_by(JsString::utf16_cmp);
        names.dedup();
        if read_descriptors
            && let Some(name) = names
                .iter()
                .find(|name| marker.as_ref() != Some(*name) && !record.exports.contains_key(*name))
        {
            return Err(InterpreterError::UninitializedBinding {
                name: name.to_string(),
            });
        }
        Ok(Some(names))
    }

    /// A static named import links a cell. Its compiler-emitted read and
    /// immediately following InitBinding install a watcher that initializes
    /// the cell on publication. Only a guest value read observes the TDZ.
    fn linking_named_import(
        &self,
        module: Option<&Ir3Module>,
        id: ObjectId,
        name: &JsString,
    ) -> bool {
        let Some(module) = module else {
            return false;
        };
        let (obj, dst) = match module.instructions.get(self.ip) {
            Some(Ir3Instruction::GetPropertyStatic {
                obj,
                key_pool_index,
                dst,
            }) if module.constant_pool.get(*key_pool_index as usize) == Some(name) => (*obj, *dst),
            Some(Ir3Instruction::GetProperty { obj, key, dst }) => {
                if !matches!(self.read_reg(*key), Ok(Value::Str(property)) if &property == name) {
                    return false;
                }
                (*obj, *dst)
            }
            _ => return false,
        };
        let Some(Ir3Instruction::InitBinding {
            name_pool_index,
            src,
        }) = module.instructions.get(self.ip.saturating_add(1))
        else {
            return false;
        };
        if *src != dst || !matches!(self.read_reg(obj), Ok(Value::Object(owner)) if owner == id) {
            return false;
        }
        let local = Self::scoped_constant_name(module, *name_pool_index);
        self.scope_chain
            .resolve(local.as_ref())
            .is_some_and(|(_, binding)| binding.kind == BindingKind::Import)
    }

    /// When `[[Set]]` of `key` on `object_id` (its own receiver) takes the
    /// ordinary path with nothing to observe: the number of objects
    /// `reflect_observe_selected_property` visits, else `None` (bd-9vouw.504).
    ///
    /// It holds for a plain extensible object (no array, wrapper, binary
    /// storage, Proxy, import.meta or built-in prototype) whose chain is
    /// ordinary objects without mutation or binary-storage labels, when the
    /// first object holding `key` has it as a writable data property with a
    /// Public stored label and no object before it answers through a
    /// prototype getter or a read-only virtual property. Any active context
    /// must be Public, as must a pending callback result. The ordinary path's
    /// observations then add Public to Public and its admissions join Public,
    /// so what remains of them is one budget check and one charge per object
    /// visited plus three admissions.
    pub(super) fn plain_store_observation_steps(
        &self,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
    ) -> Option<u32> {
        #[cfg(test)]
        if FORCE_GENERIC_STORES.with(std::cell::Cell::get) {
            return None;
        }
        let name = key.as_str()?;
        if name == "__proto__"
            || self
                .active_inline_callback_context_label
                .as_ref()
                .is_some_and(|context| !matches!(context, Label::Public))
            || self
                .pending_hostcall_result_label
                .as_ref()
                .is_some_and(|label| !matches!(label, Label::Public))
        {
            return None;
        }
        let ordinary = |object: &HeapObject, id: ObjectId| {
            !(object.is_import_meta
                || object.is_array
                || object.primitive_value().is_some()
                || object.array_buffer.is_some()
                || object.typed_array.is_some()
                || object.data_view.is_some()
                || object.brand() == Some(PROXY_TYPE_TAG)
                || self.object_mutation_labels.contains_key(&id)
                || self.is_module_namespace(id))
        };
        let receiver = self.heap.get(object_id.0 as usize)?;
        if !ordinary(receiver, object_id)
            || receiver.is_frozen
            || self.builtin_prototype_name(object_id).is_some()
        {
            return None;
        }
        let mut current = object_id;
        let mut steps = 0u32;
        loop {
            steps += 1;
            if steps > 32 {
                return None;
            }
            let object = self.heap.get(current.0 as usize)?;
            if !ordinary(object, current) {
                return None;
            }
            if object.contains_own_runtime_property(key) {
                let writable_data = Self::own_accessor_for_set(object, key).is_none()
                    && object.own_property_attributes(key).writable;
                let public = if object.property_labels_is_empty() {
                    true
                } else {
                    matches!(
                        self.own_stored_runtime_property_label(current, key),
                        Label::Public
                    )
                };
                // An inherited key is defined on the receiver, which must
                // take new properties.
                let definable = current == object_id || receiver.extensible();
                return (writable_data && public && definable).then_some(steps);
            }
            if !self.virtual_property_is_writable(current, key)
                || self.prototype_getter_at(current, key).is_some()
            {
                return None;
            }
            match self.observable_prototype_link(object, current) {
                Some(next) => current = next,
                // The key is new: [[Set]] defines it on the receiver.
                None => return receiver.extensible().then_some(steps),
            }
        }
    }

    /// Descriptor selection for OrdinarySet. The caller tests presence
    /// separately. An accessor without a setter still rejects the write.
    fn own_accessor_for_set(object: &HeapObject, key: &RuntimePropertyKey) -> Option<Value> {
        match key {
            RuntimePropertyKey::String(name) => object.properties.get_exact_accessor(name).cloned(),
            RuntimePropertyKey::Symbol(_) => object
                .own_runtime_property_value(key)
                .filter(|value| matches!(value, Value::Accessor { .. })),
        }
    }

    /// Whether an assignment to `key` runs a setter and leaves the property as
    /// it is. Its label then says how the accessor was chosen, and stays: the
    /// assigned value has its own label wherever the setter puts it.
    pub(super) fn owns_accessor(&self, object_id: ObjectId, key: &RuntimePropertyKey) -> bool {
        self.heap
            .get(object_id.0 as usize)
            .is_some_and(|object| Self::own_accessor_for_set(object, key).is_some())
    }

    pub(super) fn proxy_aware_set_runtime_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        value: Value,
        receiver: Value,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        self.proxy_aware_set_labelled(module, object_id, key, value, receiver, depth, None)
    }

    /// A caller whose observation scope does not say what the assigned value
    /// holds leaves it to the paths of `proxy_aware_set_labelled` that use it.
    pub(super) fn observe_assigned_label(
        &mut self,
        assigned: Option<&Label>,
    ) -> Result<(), InterpreterError> {
        match (assigned, &self.active_inline_callback_context_label) {
            (Some(label), Some(context)) if label > context => {
                self.check_temporary_memory_budget(Self::estimate_label_bytes(label))?;
                self.json_observe_label(label.clone())
            }
            _ => Ok(()),
        }
    }

    /// The same for a caller that knows the label of the assigned value; see
    /// `resolve_accessor_set`.
    #[expect(
        clippy::too_many_arguments,
        reason = "[[Set]] with its receiver, its depth and the label of the value"
    )]
    pub(super) fn proxy_aware_set_labelled(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        value: Value,
        receiver: Value,
        depth: u32,
        assigned: Option<&Label>,
    ) -> Result<bool, InterpreterError> {
        // ECMA-262 10.4.6.9: namespace [[Set]] always refuses, without
        // inspecting Receiver, including a distinct object, inheritance or
        // transparent Proxy forwarding. Writable export descriptors support
        // reflection and do not authorize the ordinary descriptor path.
        // [[DefineOwnProperty]] retains its separate SameValue behavior.
        if self.is_module_namespace(object_id) {
            return Ok(false);
        }
        if let Some(receiver) = Self::prototype_object(&receiver) {
            self.run_pre_prototype_write_hook(module, receiver, key)?;
        }
        // bd-9vouw.504: the ordinary store with nothing to observe. Its
        // effects other than the write: without a context, none; in a Public
        // one, a budget check of the unchanged state (first made by
        // observe_scoped_callback_result) and one charge per object
        // reflect_observe_selected_property visits plus one per admission
        // (the object, the receiver and the resolved receiver), in that order.
        // A store into the receiver's own or a new key of a non-array object
        // ends in set_object_runtime_property.
        if depth == 0
            && matches!(&receiver, Value::Object(id) if *id == object_id)
            && let Some(steps) = self.plain_store_observation_steps(object_id, key)
        {
            if self.active_inline_callback_context_label.is_some() {
                self.check_temporary_memory_budget(0)?;
                for _ in 0..steps + 3 {
                    self.json_charge_work()?;
                }
            }
            self.set_object_runtime_property_ref(object_id, key, value)?;
            return Ok(true);
        }
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded Proxy set recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        if self.is_import_meta_object(object_id)? && key.as_str() != Some("resolve") {
            if let Some(key) = key.as_str() {
                self.record_import_meta_contract_access(key, false);
            }
            return Err(InterpreterError::TypeError {
                expected: "read-only import.meta contract field".to_string(),
                got: key
                    .as_str()
                    .map_or_else(|| key.diagnostic(), |key| format!("import.meta.{key}")),
            });
        }
        let Some((target, handler)) = self.active_proxy_record(object_id, "set")? else {
            if self.active_inline_callback_context_label.is_some() {
                // A Proxy trap getter may have raised the context after the
                // Reflect entry check and then returned undefined. Admission
                // at the actual mutation site must include that observation.
                self.observe_scoped_callback_result()?;
                self.reflect_observe_selected_property(object_id, key)?;
                self.reflect_admit_mutation_label(object_id)?;
                if let Value::Object(receiver) = &receiver {
                    self.reflect_admit_mutation_label(*receiver)?;
                }
            }
            // [[Set]] of `__proto__` that reaches %Object.prototype%'s
            // accessor runs its setter (Annex B.2.2.1.2), as SetProperty
            // does: Object.assign and Reflect.set of a `__proto__` key set
            // the prototype, and a refused change is a TypeError
            // (bd-9vouw.318). They defined an own `__proto__` data property.
            if key.as_str() == Some("__proto__")
                && receiver == Value::Object(object_id)
                && self.proto_key_reaches_accessor(object_id)
            {
                if let Some(new_proto) = self.prototype_link_for_value(module, &value)?
                    && !self.object_set_prototype(module, object_id, new_proto, 0)?
                {
                    return Err(self.refused_prototype_change(module, object_id));
                }
                return Ok(true);
            }
            if self
                .heap
                .get(object_id.0 as usize)
                .is_some_and(|object| object.typed_array.is_some())
            {
                self.observe_assigned_label(assigned)?;
            }
            let mut define_on_receiver = false;
            if let Some(key) = key.as_str() {
                match self
                    .typed_array_set_runtime_property(module, object_id, key, &value, &receiver)?
                {
                    Some(TypedArraySetOutcome::Done(success)) => {
                        if let Some(label) = assigned
                            && *label != Label::Public
                        {
                            self.join_written_bytes_label(object_id, label)?;
                        }
                        return Ok(success);
                    }
                    Some(TypedArraySetOutcome::DefineOnReceiver) => define_on_receiver = true,
                    None => {}
                }
            }
            // A String wrapper's own indices and `length` are non-writable
            // (ES2020 9.4.3.1): OrdinarySet fails, so `Object.assign('a',
            // [1])` throws and a sloppy `wrapper[0] = 'x'` does nothing. The
            // write created an ordinary own property.
            if key
                .as_str()
                .is_some_and(|key| self.string_wrapper_own_property(object_id, key).is_some())
            {
                return Ok(false);
            }
            let mut owner = object_id;
            let mut owner_depth = depth;
            if !define_on_receiver {
                loop {
                    if owner_depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                        return Err(InterpreterError::StackOverflow {
                            depth: owner_depth as usize,
                            max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
                        });
                    }
                    // OrdinarySet delegates to the prototype's [[Set]] before
                    // consulting the receiver. Preserve that receiver exactly. A
                    // typed array's [[Set]] answers numeric keys itself
                    // (ES2024 10.4.5.5).
                    if owner != object_id
                        && (self.proxy_record(owner)?.is_some()
                            || self.is_module_namespace(owner)
                            || self
                                .heap
                                .get(owner.0 as usize)
                                .is_some_and(|object| object.typed_array.is_some()))
                    {
                        return self.proxy_aware_set_labelled(
                            module,
                            owner,
                            key,
                            value,
                            receiver,
                            owner_depth,
                            assigned,
                        );
                    }
                    let Some(object) = self.heap.get(owner.0 as usize) else {
                        return Err(InterpreterError::ObjectNotFound { id: owner.0 });
                    };
                    // Skip the DataView and ArrayBuffer slot mirrors so a
                    // write reaches the prototype's getter-only accessor.
                    // TypedArray reads its slots directly in the getter.
                    let slot = key
                        .as_str()
                        .is_some_and(|name| Self::binary_slot_key(object, name));
                    if !slot && object.contains_own_runtime_property(key) {
                        if let Some(property) = Self::own_accessor_for_set(object, key) {
                            self.observe_stored_label(owner, key)?;
                            return self
                                .resolve_accessor_set(module, property, receiver, value, assigned);
                        }
                        // ES2020 9.1.9.2 OrdinarySetWithOwnDescriptor: an own or
                        // inherited non-writable data property rejects the write.
                        if !object.own_property_attributes(key).writable {
                            return Ok(false);
                        }
                        break;
                    }
                    // bd-9vouw.17: so do %Function.prototype%'s virtual `length`
                    // and `name` (ES2020 19.2.3); a write must not shadow them
                    // with a new own property.
                    if !self.virtual_property_is_writable(owner, key) {
                        return Ok(false);
                    }
                    // A built-in prototype's getter-only accessor
                    // (`RegExp.prototype.source`, `Map.prototype.size`) has no
                    // setter, so OrdinarySet fails (ES2020 9.1.9.2 step 3.e): a
                    // sloppy `re.source = 'x'` does nothing and a strict one
                    // throws. The write created an own property that then
                    // answered reads (bd-9vouw.150). Event's returnValue and
                    // cancelBubble have setters in the DOM and keep the old
                    // behavior.
                    if let Some(getter) = self.prototype_getter_at(owner, key)
                        && !matches!(
                            getter.module_specifier.0.as_deref(),
                            Some("Event.returnValue" | "Event.cancelBubble")
                        )
                    {
                        // Object.prototype.__proto__ has a setter, called on
                        // the receiver (bd-9vouw.284).
                        if getter.module_specifier.0.as_deref() == Some("Object.__proto__") {
                            self.observe_assigned_label(assigned)?;
                            self.object_proto_setter_call(module, receiver, value)?;
                            return Ok(true);
                        }
                        return Ok(false);
                    }
                    // OrdinarySet follows the same observable prototype chain
                    // as [[Get]], including implicit Object/Array prototypes.
                    // Literal initialization uses CreateDataProperty and is
                    // independent of these inherited descriptors (bd-9vouw.280).
                    match self.observable_prototype_link(object, owner) {
                        Some(prototype) => {
                            owner = prototype;
                            owner_depth += 1;
                        }
                        None => break,
                    }
                }
            }
            // No setter runs: the value is stored, or a Proxy gets it.
            self.observe_assigned_label(assigned)?;
            // OrdinarySetWithOwnDescriptor consults Receiver.[[GetOwnProperty]]
            // and then Receiver.[[DefineOwnProperty]]. Unwrapping a Proxy here
            // skips both traps, including splice's species-result length write.
            // The descriptor walk above still owns inherited setter dispatch.
            let proxy_receiver = match &receiver {
                Value::Object(id) => Some(*id),
                Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::CallableProxy =>
                {
                    Some(Self::callable_proxy_record_id(builtin)?)
                }
                _ => None,
            };
            if let Some(receiver_id) = proxy_receiver
                && self.proxy_record(receiver_id)?.is_some()
            {
                let current =
                    self.proxy_target_descriptor_fields(module, receiver_id, key, depth + 1)?;
                self.observe_scoped_callback_result()?;
                if self.active_inline_callback_context_label.is_some() {
                    self.reflect_admit_mutation_label(receiver_id)?;
                }
                let fields = if let Some(current) = current {
                    if current.is_accessor() || current.writable != Some(true) {
                        return Ok(false);
                    }
                    PropertyDescriptorFields {
                        value: Some(value),
                        ..PropertyDescriptorFields::default()
                    }
                } else {
                    PropertyDescriptorFields {
                        value: Some(value),
                        writable: Some(true),
                        enumerable: Some(true),
                        configurable: Some(true),
                        ..PropertyDescriptorFields::default()
                    }
                };
                let write_label = if self.active_inline_callback_context_label.is_some() {
                    self.json_parse_context_label()?
                } else {
                    let exec_label = self
                        .active_execution_context_label()
                        .cloned()
                        .unwrap_or(Label::Public);
                    if exec_label != Label::Public {
                        self.join_object_mutation_label(receiver_id, &exec_label)?;
                    }
                    exec_label
                };
                return self.proxy_aware_define_own_property_with_label(
                    module,
                    receiver_id,
                    key.clone(),
                    fields,
                    &write_label,
                    depth + 1,
                );
            }
            // Resolve backing storage only after the descriptor walk has ruled
            // out an inherited setter: setters and Proxy traps must receive
            // the original callable, promise or iterator identity. A data
            // write may materialize that receiver's own storage (bd-9vouw.280).
            let receiver_id = if Self::stores_own_properties_on_backing(&receiver) {
                self.own_property_holder(module, &receiver, true)?
            } else {
                self.proxy_set_receiver_object(&receiver)?
            };
            let Some(receiver_id) = receiver_id else {
                return Ok(false);
            };
            if self.is_module_namespace(receiver_id) {
                // A transparent Proxy receiver forwards an unchanged data
                // value through [[DefineOwnProperty]], as Node does. A bare
                // namespace receiver still rejects even a SameValue write.
                if key.string().is_some()
                    && matches!(&receiver, Value::Object(id) if *id != receiver_id)
                {
                    return self.define_own_property_from_descriptor(
                        receiver_id,
                        key.clone(),
                        PropertyDescriptorFields {
                            value: Some(value),
                            ..PropertyDescriptorFields::default()
                        },
                    );
                }
                return Ok(false);
            }
            if self.active_inline_callback_context_label.is_some() {
                self.reflect_admit_mutation_label(receiver_id)?;
            }
            // A write over a canonical prototype's virtual property keeps its
            // attributes (bd-9vouw.379).
            self.materialize_virtual_own_property(receiver_id, key)?;
            let receiver_is_typed_array = self
                .heap
                .get(receiver_id.0 as usize)
                .ok_or(InterpreterError::ObjectNotFound { id: receiver_id.0 })?
                .typed_array
                .is_some();
            if receiver_is_typed_array {
                // ES2024 10.1.9.2 OrdinarySetWithOwnDescriptor -> Receiver.[[DefineOwnProperty]]
                // (10.4.5.3 TypedArray exotic): valid canonical numeric indices coerce and
                // write into the TypedArray's buffer (even when non-extensible), while
                // out-of-bounds or non-integer canonical numeric indices return false without
                // coercing `value` or creating an ordinary property.
                let write_label = self
                    .active_inline_callback_context_label
                    .clone()
                    .or_else(|| self.active_execution_context_label().cloned())
                    .unwrap_or(Label::Public);
                if let Some(defined) = self.typed_array_define_own_property_with_label(
                    module,
                    receiver_id,
                    key,
                    &PropertyDescriptorFields {
                        value: Some(value.clone()),
                        ..PropertyDescriptorFields::default()
                    },
                    &write_label,
                )? {
                    return Ok(defined);
                }
            }
            let Some(receiver_object) = self.heap.get(receiver_id.0 as usize) else {
                return Err(InterpreterError::ObjectNotFound { id: receiver_id.0 });
            };
            if receiver_object.is_frozen
                || (!receiver_object.extensible()
                    && !receiver_object.contains_own_runtime_property(key))
                || (receiver_object.contains_own_runtime_property(key)
                    && !receiver_object.own_property_attributes(key).writable)
                || Self::own_accessor_for_set(receiver_object, key).is_some()
            {
                // OrdinarySetWithOwnDescriptor does not invoke or overwrite
                // an accessor on a distinct receiver of a data-property write.
                return Ok(false);
            }
            // CreateDataProperty of an index past a non-writable `length`
            // is rejected (bd-9vouw.279).
            if Self::array_index_past_fixed_length(receiver_object, key) {
                return Ok(false);
            }
            if receiver_object.is_array && key.as_str() == Some("length") {
                // OrdinarySet has accepted the receiver's writable data
                // property. Its [[DefineOwnProperty]] now owns ArraySetLength,
                // including observable coercion and attributes changed by it.
                // This covers Reflect.set, Object.assign and borrowed array
                // writes as well as direct assignment and Proxy forwarding.
                let write_label = self
                    .active_inline_callback_context_label
                    .clone()
                    .unwrap_or(Label::Public);
                return self.proxy_aware_define_own_property_with_label(
                    module,
                    receiver_id,
                    key.clone(),
                    PropertyDescriptorFields {
                        value: Some(value),
                        ..PropertyDescriptorFields::default()
                    },
                    &write_label,
                    depth + 1,
                );
            }
            if let Some(context_label) = self.active_inline_callback_context_label.clone() {
                let existing = self.own_stored_runtime_property_label(receiver_id, key);
                let combined = existing.join(&context_label);
                self.set_own_runtime_property_label(receiver_id, key, &combined)?;
                if let Err(err) = self.set_object_runtime_property(receiver_id, key.clone(), value)
                {
                    self.set_own_runtime_property_label(receiver_id, key, &existing)?;
                    return Err(err);
                }
            } else {
                self.set_object_runtime_property(receiver_id, key.clone(), value)?;
            }
            // An array receiver's length grows with the index written, for
            // every caller of [[Set]]: the SetProperty instruction,
            // Object.assign (`Object.assign(vals, [4, 4])`, cli-table3's
            // column widths) and Reflect.set left it unchanged.
            if let Some(index) = key.as_str().and_then(Self::canonical_array_index_key) {
                self.maintain_array_index_assignment(receiver_id, index)?;
            }
            return Ok(true);
        };

        self.observe_assigned_label(assigned)?;
        if let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "set",
            vec![
                self.proxy_trap_target(object_id, target),
                key.value(),
                value.clone(),
                receiver.clone(),
            ],
        )? {
            if !result.is_truthy() {
                return Ok(false);
            }
            self.validate_proxy_set_trap_result(module, target, key, &value, depth + 1)?;
            return Ok(true);
        }

        self.proxy_aware_set_labelled(module, target, key, value, receiver, depth + 1, assigned)
    }

    /// Resolve the object on which ordinary `[[Set]]` creates/replaces a data
    /// property when its Proxy receiver traps have already been handled. Other
    /// callers use this only to inspect backing storage; a distinct ordinary
    /// Reflect receiver keeps its identity.
    pub(super) fn proxy_set_receiver_object(
        &self,
        receiver: &Value,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        let mut object_id = match receiver {
            Value::Object(object_id) => *object_id,
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::CallableProxy =>
            {
                Self::callable_proxy_record_id(builtin)?
            }
            _ => return Ok(None),
        };
        let mut depth = 0u32;
        while depth < MAX_PROTOTYPE_CHAIN_DEPTH {
            let Some((target, _handler)) = self.active_proxy_record(object_id, "set")? else {
                return Ok(Some(object_id));
            };
            object_id = target;
            depth += 1;
        }
        Err(InterpreterError::TypeError {
            expected: "bounded Proxy receiver recursion".to_string(),
            got: format!("depth {depth}"),
        })
    }

    fn is_regexp_constructor_backing(&self, id: ObjectId) -> bool {
        let builtin = BuiltinFunction::standard_constructor("RegExp");
        Self::builtin_function_own_property_key(&builtin)
            .ok()
            .and_then(|key| self.function_prototypes.get(&key))
            == Some(&id)
    }

    pub(super) fn proxy_aware_has_runtime_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded Proxy has recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        let Some((target, handler)) = self.active_proxy_record(object_id, "has")? else {
            if self.active_inline_callback_context_label.is_some() {
                self.reflect_observe_selected_property(object_id, key)?;
            }
            let mut id = object_id;
            let mut depth = depth;
            let ends_with_default_link = loop {
                if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
                    return Err(InterpreterError::StackOverflow {
                        depth: depth as usize,
                        max: MAX_PROTOTYPE_CHAIN_DEPTH as usize,
                    });
                }
                if id != object_id && self.proxy_record(id)?.is_some() {
                    return self.proxy_aware_has_runtime_property(module, id, key, depth);
                }
                if let Some(name) = key.as_str() {
                    if self.writable_state_view_value(id, name).is_some() {
                        return Ok(true);
                    }
                    if let Some(value) = self.typed_array_indexed_get_property(id, name)? {
                        return Ok(!matches!(value, Value::Undefined));
                    }
                    if self.string_wrapper_own_property(id, name).is_some() {
                        return Ok(true);
                    }
                }
                let object = self
                    .heap
                    .get(id.0 as usize)
                    .ok_or(InterpreterError::ObjectNotFound { id: id.0 })?;
                if object.contains_own_runtime_property(key)
                    || key
                        .string()
                        .is_some_and(|name| self.pending_namespace_export(id, name))
                    || self.prototype_getter_at(id, key).is_some()
                    || (key.as_str().is_some_and(is_legacy_regexp_static)
                        && self.is_regexp_constructor_backing(id))
                    || self.canonical_prototype_virtual_property(id, key).is_some()
                    || self.implicit_array_prototype_value(object, key).is_some()
                {
                    return Ok(true);
                }
                depth += 1;
                let Some(next) = self.observable_prototype_link(object, id) else {
                    break !object.is_null_prototype;
                };
                id = next;
            };
            if matches!(
                key,
                RuntimePropertyKey::Symbol(symbol) if *symbol == WellKnownSymbol::Iterator.id()
            ) {
                return Ok(self.url_search_params.contains_key(&object_id)
                    && !self.canonical_virtual_property_deleted("URLSearchParams", key));
            }
            let Some(name) = key.as_str() else {
                return Ok(false);
            };
            if name == "size" {
                return Ok(self
                    .collection_size_owner(object_id)
                    .is_some_and(|owner| !self.canonical_virtual_property_deleted(owner, key)));
            }
            return Ok(ends_with_default_link
                && (name == "constructor" || Self::object_prototype_method(name).is_some())
                && !self.builtin_prototypes.contains_key("Object"));
        };

        if let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "has",
            vec![self.proxy_trap_target(object_id, target), key.value()],
        )? {
            if result.is_truthy() {
                return Ok(true);
            }
            self.validate_proxy_property_absence(module, target, key, "has", depth + 1)?;
            return Ok(false);
        }

        // A callable proxy without the trap asks its function target.
        if let Some(module) = module
            && let Some(function) = self.proxy_call_target(object_id)
        {
            return match &function {
                Value::BuiltinFunction(inner)
                    if inner.kind == BuiltinFunctionKind::CallableProxy =>
                {
                    let inner = Self::callable_proxy_record_id(inner)?;
                    self.proxy_aware_has_runtime_property(Some(module), inner, key, depth + 1)
                }
                _ => self.function_has_property(module, &function, key),
            };
        }
        self.proxy_aware_has_runtime_property(module, target, key, depth + 1)
    }

    pub(super) fn proxy_aware_delete_runtime_property(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded Proxy delete recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        let Some((target, handler)) = self.active_proxy_record(object_id, "deleteProperty")? else {
            self.validate_executable_property_key(key)?;
            if key
                .string()
                .is_some_and(|name| self.pending_namespace_export(object_id, name))
            {
                return Ok(false);
            }
            // bd-9vouw.93: a canonical prototype's virtual own property (a
            // method, `constructor`, @@iterator) is configurable, so deleting
            // it, or a stored property shadowing it, leaves it absent:
            // `delete Array.prototype.fill` returned true and left `fill`.
            // Its accessors (`Map.prototype.size`) too: `delete` returned true
            // and left them, own and with a descriptor (bd-9vouw.249).
            let virtual_property = self
                .canonical_prototype_virtual_property(object_id, key)
                .is_some()
                || self.prototype_getter_at(object_id, key).is_some();
            let object = self
                .heap
                .get(object_id.0 as usize)
                .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
            if object.is_array && key.as_str() == Some("length") {
                return Ok(false);
            }
            if let Some(Value::Str(text)) = object.primitive_value()
                && let Some(name) = key.as_str()
                && Self::string_has_own_property(text, name)
            {
                return Ok(false);
            }
            if let Some(view) = &object.typed_array
                && let Some(index) = key.as_str().and_then(Self::typed_array_integer_index_key)
            {
                return Ok(index >= view.length);
            }
            // [[Delete]] reports success, not whether a map entry was removed.
            // An absent own property succeeds even on a frozen object or when
            // an inherited property with the same name remains observable.
            if !object.contains_own_runtime_property(key) {
                if virtual_property {
                    if object.is_frozen {
                        return Ok(false);
                    }
                    self.delete_virtual_own_property(object_id, key)?;
                }
                return Ok(true);
            }
            // ES2020 9.1.10.1 OrdinaryDelete: a non-configurable own property
            // is not deleted.
            if !object.own_property_attributes(key).configurable {
                return Ok(false);
            }
            if self.active_inline_callback_context_label.is_some() {
                self.observe_scoped_callback_result()?;
                self.reflect_admit_mutation_label(object_id)?;
            }
            let removed = self.remove_object_runtime_property(object_id, key)?;
            if removed && virtual_property {
                self.delete_virtual_own_property(object_id, key)?;
            }
            return Ok(removed);
        };

        if let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "deleteProperty",
            vec![self.proxy_trap_target(object_id, target), key.value()],
        )? {
            if !result.is_truthy() {
                return Ok(false);
            }
            self.validate_proxy_property_absence(module, target, key, "deleteProperty", depth + 1)?;
            return Ok(true);
        }

        self.proxy_aware_delete_runtime_property(module, target, key, depth + 1)
    }

    pub(super) fn ordinary_own_property_key_values(
        &self,
        object_id: ObjectId,
    ) -> Result<Vec<Value>, InterpreterError> {
        self.ordinary_own_keys(object_id, true)
    }

    /// Reflect.ownKeys and Object.getOwnPropertyNames share the same order.
    /// A names-only request never needs to walk the object's symbol table.
    pub(super) fn ordinary_own_keys(
        &self,
        object_id: ObjectId,
        include_symbols: bool,
    ) -> Result<Vec<Value>, InterpreterError> {
        if let Some(names) = self.linked_namespace_names(object_id, false)? {
            return Ok(names
                .into_iter()
                .map(Value::Str)
                .chain(include_symbols.then_some(Value::Symbol(WellKnownSymbol::ToStringTag.id())))
                .collect());
        }
        let mut keys: Vec<Value> = self
            .indexed_own_entries(object_id)?
            .into_iter()
            .map(|(key, _)| Value::Str(key))
            .collect();
        let string_wrapper = matches!(self.primitive_wrapper_value(object_id), Some(Value::Str(_)));
        let virtual_keys = self.canonical_prototype_virtual_own_keys(object_id);
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        let mut stored = object
            .properties
            .exact_keys()
            .into_iter()
            .filter(|key| self.own_runtime_property_visible(object_id, key))
            .peekable();
        // Both stores enumerate their own indices in ascending order. A
        // String's extra indices are necessarily beyond its code units.
        // Consume this prefix before adding even the oldest intrinsic names.
        if string_wrapper || !virtual_keys.is_empty() {
            while let Some(key) = stored.next_if(|key| {
                key.as_str()
                    .and_then(Self::canonical_array_index_key)
                    .is_some()
            }) {
                keys.push(Value::Str(key));
            }
        }
        if string_wrapper {
            keys.push(Value::str("length"));
        }
        keys.extend(
            virtual_keys
                .iter()
                .filter(|key| matches!(key, Value::Str(_)))
                .cloned(),
        );
        keys.extend(
            stored
                .filter(|key| !(string_wrapper && key.as_str() == Some("length")))
                .map(Value::Str)
                .filter(|key| !virtual_keys.contains(key)),
        );
        if include_symbols {
            keys.extend(
                virtual_keys
                    .iter()
                    .filter(|key| matches!(key, Value::Symbol(_)))
                    .cloned(),
            );
            keys.extend(
                object
                    .properties
                    .baseline_symbol_key_order()
                    .iter()
                    .copied()
                    .map(engine_symbol_id)
                    .map(Value::Symbol)
                    .filter(|key| !virtual_keys.contains(key)),
            );
        }
        Ok(keys)
    }

    /// bd-9vouw.122: %Array.prototype%'s intrinsic keys, including its
    /// stored `length`, `constructor`, the methods this engine serves,
    /// and @@iterator. Empty for any other object. Without them
    /// `Object.getOwnPropertyNames(Array.prototype)` was empty (Node: 40
    /// names). @@unscopables is an ordinary own property
    /// (install_array_unscopables), listed after these.
    ///
    /// bd-9vouw.249: every other prototype that serves its methods
    /// virtually (VIRTUAL_METHOD_PROTOTYPES) lists `constructor`, the methods
    /// this engine serves among those Node v22.2.0 records for it
    /// (BUILTIN_FUNCTION_LENGTHS, in that table's order), then its accessors
    /// (PROTOTYPE_GETTERS). `Object.getOwnPropertyNames(Map.prototype)` was
    /// empty. No-claim: the methods are in alphabetical order, not Node's
    /// creation order.
    ///
    /// The other canonical prototypes list what
    /// [`Self::canonical_prototype_own_virtual_value`] supplies for them the
    /// same way: Object.prototype its `constructor` and methods,
    /// Error.prototype its `constructor` and `toString`, a NativeError's or a
    /// concrete typed array's prototype its `constructor`. Each was missing
    /// from `Object.getOwnPropertyNames` (Object.prototype listed nothing)
    /// though `hasOwnProperty` answered true.
    pub(super) fn canonical_prototype_virtual_own_keys(&self, object_id: ObjectId) -> Vec<Value> {
        let Some(name) = self.builtin_prototype_name(object_id) else {
            return Vec::new();
        };
        if name != "Array" {
            let owner = format!("{name}.prototype");
            let methods = builtin_function_lengths::BUILTIN_FUNCTION_LENGTHS
                .iter()
                .filter(|(entry_owner, key, _)| *entry_owner == owner && !key.starts_with('['))
                .map(|(_, key, _)| *key);
            let mut names: Vec<&str> = Vec::new();
            let leading: &[&str] = if name == "Function" {
                &["length", "name", "constructor"]
            } else {
                &["constructor"]
            };
            for key in leading.iter().copied().chain(methods) {
                if !names.contains(&key)
                    && self
                        .canonical_prototype_own_virtual_value(object_id, key)
                        .is_some()
                {
                    names.push(key);
                }
            }
            for (_, key, _) in prototype_getters::PROTOTYPE_GETTERS
                .iter()
                .filter(|(entry_owner, key, _)| *entry_owner == name && !key.starts_with("@@"))
            {
                if !names.contains(key)
                    && !(self.virtual_property_deletions
                        && self.virtual_own_property_deleted(
                            object_id,
                            &RuntimePropertyKey::String(JsString::from(*key)),
                        ))
                {
                    names.push(key);
                }
            }
            return names.into_iter().map(Value::str).collect();
        }
        let mut keys: Vec<Value> = ARRAY_PROTOTYPE_OWN_NAMES
            .iter()
            .filter(|name| {
                **name == "length"
                    || self
                        .canonical_prototype_own_virtual_value(object_id, name)
                        .is_some()
            })
            .map(|name| Value::str(*name))
            .collect();
        let iterator = WellKnownSymbol::Iterator.id();
        if !self.virtual_own_property_deleted(object_id, &RuntimePropertyKey::Symbol(iterator)) {
            keys.push(Value::Symbol(iterator));
        }
        keys
    }

    pub(super) fn proxy_aware_own_property_keys(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        depth: u32,
    ) -> Result<Vec<Value>, InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded Proxy ownKeys recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        let Some((target, handler)) = self.active_proxy_record(object_id, "ownKeys")? else {
            return self.ordinary_own_property_key_values(object_id);
        };

        if let Some(result) = self.invoke_proxy_trap(
            module,
            handler,
            "ownKeys",
            vec![self.proxy_trap_target(object_id, target)],
        )? {
            let key_values = self.observable_proxy_own_keys_list(module, result)?;
            let mut seen = BTreeSet::new();
            for key_value in &key_values {
                if !matches!(key_value, Value::Str(_) | Value::Symbol(_)) {
                    return Err(self.not_a_property_name(module, key_value));
                }
                let key = self.executable_property_key_from_value(key_value);
                self.validate_executable_property_key(&key)?;
                if !seen.insert(key.clone()) {
                    return Err(InterpreterError::type_error(
                        "'ownKeys' on proxy: trap returned duplicate entries",
                    ));
                }
            }
            self.validate_proxy_own_keys_trap_result(module, object_id, target, seen, depth + 1)?;
            return Ok(key_values);
        }

        self.proxy_target_own_property_keys(module, object_id, target, depth + 1)
    }

    pub(super) fn proxy_target_own_property_keys(
        &mut self,
        module: Option<&Ir3Module>,
        proxy: ObjectId,
        target: ObjectId,
        depth: u32,
    ) -> Result<Vec<Value>, InterpreterError> {
        match self.proxy_call_target(proxy) {
            Some(function) => self.function_own_property_keys(module, &function, depth),
            None => self.proxy_aware_own_property_keys(module, target, depth),
        }
    }

    /// Whether `key` is an enumerable own String property of `object_id`.
    ///
    /// For a Proxy receiver this consults the `getOwnPropertyDescriptor` trap
    /// (ES OrdinaryOwnPropertyKeys consumers — Object.keys/values/entries,
    /// for-in, JSON — must check per-key enumerability through the trap), and
    /// falls through to the target when the trap is absent. Ordinary objects
    /// use their existing own-key visibility (bd-9trje).
    pub(super) fn own_string_key_is_enumerable(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &JsString,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded Proxy getOwnPropertyDescriptor recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        if self
            .active_proxy_record(object_id, "getOwnPropertyDescriptor")?
            .is_none()
        {
            if self.pending_namespace_export(object_id, key) {
                return Err(InterpreterError::UninitializedBinding {
                    name: key.to_string(),
                });
            }
            return Ok(self.ordinary_own_string_key_is_enumerable(object_id, key));
        }
        // Enumeration consumes [[GetOwnProperty]], including the complete
        // descriptor conversion and target invariants, not just an unchecked
        // Get of the trap result's `enumerable` field (bd-9vouw.513).
        let descriptor = self.proxy_target_descriptor_fields(
            module,
            object_id,
            &RuntimePropertyKey::String(key.clone()),
            depth,
        )?;
        Ok(descriptor.is_some_and(|fields| fields.enumerable == Some(true)))
    }

    /// Own enumerable String keys of `object_id` in ES order, honoring the
    /// Proxy `ownKeys` + `getOwnPropertyDescriptor` traps (bd-9trje). Used by
    /// the Object.keys/values/entries proxy branch.
    /// ES2020 7.3.22 EnumerableOwnPropertyNames(O, key+value) for a Proxy:
    /// [[OwnPropertyKeys]], then for each string key its [[GetOwnProperty]]
    /// and, when enumerable, its [[Get]] before the next key's descriptor
    /// (Object.entries / Object.values, bd-9vouw.347). Reading every
    /// descriptor first, then every value, ran the traps out of order.
    pub(super) fn proxy_enumerable_own_entries(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        receiver: &Value,
    ) -> Result<core_init_and_state::LabeledOwnPropertyEntries, InterpreterError> {
        // Guest traps run while native locals hold their results: no
        // collection until this returns.
        self.gc_nested_request = None;
        let prior_pending = self.take_pending_hostcall_result_label();
        let mut structural_label = self.stream_state_label(object_id);
        if let Some(storage) = self.binary_storage_label_ref(object_id) {
            structural_label = structural_label.join(storage);
        }
        let mut observed_on_error = structural_label.clone();
        let outcome: Result<Vec<(JsString, Value, Label)>, InterpreterError> = (|| {
            let keys = self.proxy_aware_own_property_keys(module, object_id, 0)?;
            if let Some(keys_label) = self.take_pending_hostcall_result_label() {
                structural_label = structural_label.join(&keys_label);
                observed_on_error = observed_on_error.join(&keys_label);
            }
            let mut entries = Vec::new();
            for key_value in keys {
                if let Value::Str(key) = key_value {
                    self.clear_pending_hostcall_result_label();
                    let enumerable =
                        self.own_string_key_is_enumerable(module, object_id, &key, 0)?;
                    if let Some(desc_label) = self.take_pending_hostcall_result_label() {
                        structural_label = structural_label.join(&desc_label);
                        observed_on_error = observed_on_error.join(&desc_label);
                    }
                    if enumerable {
                        self.clear_pending_hostcall_result_label();
                        let prop_key = RuntimePropertyKey::String(key.clone());
                        let stored_label = self.runtime_property_label(object_id, &prop_key);
                        observed_on_error = observed_on_error.join(&stored_label);
                        let value = self.proxy_aware_get_runtime_property(
                            module,
                            object_id,
                            &prop_key,
                            receiver.clone(),
                            0,
                        )?;
                        let getter_label = self
                            .take_pending_hostcall_result_label()
                            .unwrap_or(Label::Public);
                        let entry_label = structural_label.join(&stored_label).join(&getter_label);
                        observed_on_error = observed_on_error.join(&entry_label);
                        entries.push((key, value, entry_label));
                    }
                }
            }
            Ok(entries)
        })();
        let restored_base = if outcome.is_ok() {
            structural_label.clone()
        } else {
            observed_on_error
        };
        let restored = match prior_pending {
            Some(prev) => prev.join(&restored_base),
            None => restored_base,
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if outcome.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        Ok((outcome?, structural_label))
    }

    pub(super) fn proxy_own_enumerable_string_keys(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
    ) -> Result<Vec<JsString>, InterpreterError> {
        let keys = self.proxy_aware_own_property_keys(module, object_id, 0)?;
        let mut result = Vec::new();
        for key_value in keys {
            if let Value::Str(key) = key_value
                && self.own_string_key_is_enumerable(module, object_id, &key, 0)?
            {
                result.push(key);
            }
        }
        Ok(result)
    }

    /// The next `[[GetPrototypeOf]]` link in a for-in chain walk. A Proxy
    /// answers as it does to `Object.getPrototypeOf`; ordinary objects use
    /// their stored prototype (bd-9trje).
    pub(super) fn proxy_aware_prototype_link(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        if self.proxy_record(object_id)?.is_none() {
            return Ok(self.observable_prototype_of(object_id));
        }
        let prototype = self.object_get_prototype(module, object_id, 0)?;
        self.integrity_prototype(module, &prototype)
    }

    /// CopyDataProperties excludes keys *before* consulting a descriptor or
    /// invoking a getter. Copying everything and deleting excluded properties
    /// afterwards duplicates observable reads and is not object-rest semantics.
    pub(super) fn copy_data_properties(
        &mut self,
        module: Option<&Ir3Module>,
        target_id: ObjectId,
        source: Value,
        excluded: &BTreeSet<RuntimePropertyKey>,
        use_target_set: bool,
    ) -> Result<(), InterpreterError> {
        self.copy_data_properties_with_label(
            module,
            target_id,
            source,
            excluded,
            use_target_set,
            &Label::Public,
        )
    }

    /// A shaped record already owns an immutable snapshot in enumeration
    /// order. Retain the descriptor across getters and setters, never the
    /// values. Only use it when the public keys are exactly the stored names.
    pub(super) fn copy_key_shape(&self, id: ObjectId) -> Option<(Arc<ShapeDescriptor>, u64)> {
        let object = self.heap.get(id.0 as usize)?;
        let shape = object.properties.shape_descriptor()?;
        if object.is_array
            || object.brand() == Some(PROXY_TYPE_TAG)
            || object.primitive_value().is_some()
            || object.typed_array.is_some()
            || object.data_view.is_some()
            || object.array_buffer.is_some()
            || shape.len() != object.properties.exact_len()
            || !object.properties.baseline_symbol_key_order().is_empty()
            || self.writable_streams.contains_key(&id)
            || self.writable_terminal_states.contains_key(&id)
            || self.linked_namespace(id).is_some()
            || self.builtin_prototype_name(id).is_some()
        {
            return None;
        }
        // Shaped names are valid UTF-8. Match estimate_value_vec_bytes on
        // the equivalent flat JS strings, including the Value slots, even
        // though no temporary vector needs to be allocated.
        let bytes = Self::saturating_sum(shape.keys.iter().map(|name| {
            (std::mem::size_of::<Value>() as u64).saturating_add(Self::estimate_string_bytes(name))
        }));
        Some((Arc::clone(shape), bytes))
    }

    pub(super) fn copy_data_properties_with_label(
        &mut self,
        module: Option<&Ir3Module>,
        target_id: ObjectId,
        source: Value,
        excluded: &BTreeSet<RuntimePropertyKey>,
        use_target_set: bool,
        source_label: &Label,
    ) -> Result<(), InterpreterError> {
        if let Value::Str(text) = &source {
            // String own properties are UTF-16 code units, unlike string
            // iteration, which combines surrogate pairs into code points.
            for (index, unit) in text.encode_utf16().enumerate() {
                self.charge_property_copy_work()?;
                let key = RuntimePropertyKey::String(index.to_string().into());
                if !excluded.contains(&key) {
                    self.copy_data_property_write(
                        module,
                        target_id,
                        key,
                        Value::Str(JsString::from_code_units(&[unit])),
                        use_target_set,
                        source_label.clone(),
                    )?;
                }
            }
            return Ok(());
        }
        if !source.is_object_like() {
            // Null/undefined are ignored by spread. Object-rest callers perform
            // RequireObjectCoercible before entering this shared operation.
            return Ok(());
        }
        // A function's, promise's, generator's or iterator's own properties
        // are on its backing object; none exist until one was stored, except
        // RequireResolve whose own enumerable `paths` seeds on materialization.
        let create_source_backing = matches!(
            &source,
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::RequireResolve
        );
        let Some(source_id) = self.own_property_holder(module, &source, create_source_backing)?
        else {
            return Ok(());
        };
        let source_object = self
            .heap
            .get(source_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: source_id.0 })?;
        self.check_temporary_memory_budget(Self::estimate_ordered_property_map_bytes_nonalloc(
            &source_object.properties,
        ))?;
        let prior_pending = self.take_pending_hostcall_result_label();
        let mut structural_label = source_label.join(&self.stream_state_label(source_id));
        if let Some(storage) = self.binary_storage_label_ref(source_id) {
            structural_label = structural_label.join(storage);
        }
        // `structural_label` is what decides which properties are copied, and
        // labels the copy itself. The values keep their own labels; a caller
        // that sees this fail learns of all it had read.
        let mut accumulated_label = structural_label.clone();
        let mut key_bytes = 0u64;
        let result: Result<(), InterpreterError> = (|| {
            enum CopyKeys {
                Shaped(Arc<ShapeDescriptor>),
                General(Vec<Value>),
            }
            let (keys, count, reserved) =
                if let Some((shape, bytes)) = self.copy_key_shape(source_id) {
                    let count = shape.len();
                    (CopyKeys::Shaped(shape), count, bytes)
                } else {
                    let keys = self.proxy_aware_own_property_keys(module, source_id, 0)?;
                    let bytes = Self::estimate_value_vec_bytes(&keys);
                    let count = keys.len();
                    (CopyKeys::General(keys), count, bytes)
                };
            if let Some(keys_label) = self.take_pending_hostcall_result_label() {
                // A name that a trap answers can also be one that the source
                // does not have. Then the target shows it by what it lacks.
                if use_target_set {
                    self.raise_run_label(&keys_label)?;
                }
                structural_label = structural_label.join(&keys_label);
                accumulated_label = accumulated_label.join(&keys_label);
            }
            // Retain the key snapshot under the shared memory budget throughout
            // nested getters/traps, not just during the initial allocation check.
            self.apply_memory_component_delta(0, reserved)?;
            key_bytes = reserved;
            for index in 0..count {
                self.charge_property_copy_work()?;
                let key = match &keys {
                    CopyKeys::Shaped(shape) => {
                        RuntimePropertyKey::String(JsString::from(shape.keys[index].as_str()))
                    }
                    CopyKeys::General(keys) => {
                        self.executable_property_key_from_value(&keys[index])
                    }
                };
                if excluded.contains(&key) {
                    continue;
                }
                self.clear_pending_hostcall_result_label();
                let enumerable = self.copy_own_key_is_enumerable(module, source_id, &key, 0)?;
                if let Some(desc_label) = self.take_pending_hostcall_result_label() {
                    structural_label = structural_label.join(&desc_label);
                    accumulated_label = accumulated_label.join(&desc_label);
                }
                if !enumerable {
                    continue;
                }
                if let Some(module) = module {
                    self.run_pre_runtime_property_access_hook(module, source_id, &key)?;
                }
                self.clear_pending_hostcall_result_label();
                // What one value is says nothing about the next one: only the
                // properties copied so far count for what follows, and they
                // are in `structural_label`.
                let mut observation = if self.active_inline_callback_context_label.is_some() {
                    Some(self.begin_property_observation(std::iter::empty())?)
                } else {
                    None
                };
                let mut read = self.read_property_to_copy(
                    module,
                    (source_id, &source),
                    &key,
                    &structural_label,
                    &mut accumulated_label,
                );
                // Nor does it say whether a setter runs: that there is such a
                // property does.
                if use_target_set && let Some(saved) = observation.take() {
                    let (value, mut label) = self.finish_property_read_observation(saved, read)?;
                    if let Some(observed) = self.take_pending_hostcall_result_label() {
                        label = label.join(&observed);
                        accumulated_label = accumulated_label.join(&observed);
                    }
                    observation = Some(self.begin_property_observation(std::iter::empty())?);
                    read = self
                        .json_observe_label(structural_label.clone())
                        .map(|()| (value, label));
                }
                let copied = read.and_then(|(value, label)| {
                    self.copy_data_property_write(
                        module,
                        target_id,
                        key,
                        value,
                        use_target_set,
                        label,
                    )
                });
                match observation {
                    Some(saved) => self.finish_property_read_observation(saved, copied)?,
                    None => copied?,
                }
                if let Some(setter_label) = self.take_pending_hostcall_result_label() {
                    accumulated_label = accumulated_label.join(&setter_label);
                }
            }
            Ok(())
        })();
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(key_bytes);
        let observed = if result.is_ok() {
            structural_label
        } else {
            accumulated_label
        };
        let restored = match prior_pending {
            Some(prev) => prev.join(&observed),
            None => observed,
        };
        if restored != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(restored))?;
            self.observe_scoped_callback_result()?;
        } else if result.is_err() && self.pending_hostcall_result_label.is_some() {
            self.observe_scoped_callback_result()?;
        }
        result
    }

    pub(super) fn charge_property_copy_work(&mut self) -> Result<(), InterpreterError> {
        let next = self.instructions_executed.checked_add(1);
        if next.is_none_or(|next| next > self.config.instruction_budget) {
            return Err(InterpreterError::BudgetExhausted {
                executed: self.instructions_executed,
                budget: self.config.instruction_budget,
            });
        }
        self.instructions_executed = next.expect("instruction budget checked above");
        Ok(())
    }

    pub(super) fn copy_own_key_is_enumerable(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        key: &RuntimePropertyKey,
        depth: u32,
    ) -> Result<bool, InterpreterError> {
        if depth >= MAX_PROTOTYPE_CHAIN_DEPTH {
            return Err(InterpreterError::TypeError {
                expected: "bounded object-copy descriptor recursion".to_string(),
                got: format!("depth {depth}"),
            });
        }
        self.check_namespace_descriptor(object_id, key)?;
        if self
            .active_proxy_record(object_id, "getOwnPropertyDescriptor")?
            .is_some()
        {
            // Copying consumes the same checked [[GetOwnProperty]] operation
            // as key/value enumeration, including Symbol-keyed descriptors.
            let descriptor = self.proxy_target_descriptor_fields(module, object_id, key, depth)?;
            return Ok(descriptor.is_some_and(|fields| fields.enumerable == Some(true)));
        }
        let object = self
            .heap
            .get(object_id.0 as usize)
            .ok_or(InterpreterError::ObjectNotFound { id: object_id.0 })?;
        // A typed array's in-range indices are enumerable own properties
        // that live in its buffer, not among the heap entries.
        if let (Some(view), RuntimePropertyKey::String(name)) = (&object.typed_array, key)
            && name
                .as_str()
                .and_then(Self::typed_array_integer_index_key)
                .is_some_and(|index| index < view.length)
        {
            return Ok(true);
        }
        // So are a String wrapper's code-unit indices, which are not heap
        // entries either; its `length` is not enumerable (ES2020 9.4.3.1).
        // Object.assign({}, new String('ab')) copied nothing (bd-9vouw.356).
        if let RuntimePropertyKey::String(name) = key
            && let Some(name) = name.as_str()
            && self.string_wrapper_own_property(object_id, name).is_some()
        {
            return Ok(name != "length");
        }
        // Recheck existence per key: an earlier getter may delete a later
        // property, even though that key remains in the ownKeys snapshot.
        // CopyDataProperties and Object.assign copy only [[Enumerable]] keys.
        Ok(object.contains_own_runtime_property(key)
            && object.own_property_attributes(key).enumerable
            && match key {
                RuntimePropertyKey::String(name) => {
                    self.own_runtime_property_visible(object_id, name)
                }
                RuntimePropertyKey::Symbol(_) => true,
            })
    }

    /// Get(source, key), and the label of the value. `seen` takes the label of
    /// everything read.
    fn read_property_to_copy(
        &mut self,
        module: Option<&Ir3Module>,
        (source_id, source): (ObjectId, &Value),
        key: &RuntimePropertyKey,
        structural_label: &Label,
        seen: &mut Label,
    ) -> Result<(Value, Label), InterpreterError> {
        let stored_label = self.runtime_property_label(source_id, key);
        *seen = seen.join(&stored_label);
        let copied =
            self.copied_from_getter(module, source_id, key, source.clone(), structural_label)?;
        let (value, getter_label) = match copied {
            Some(read) => read,
            None => {
                let value = self.proxy_aware_get_runtime_property(
                    module,
                    source_id,
                    key,
                    source.clone(),
                    0,
                )?;
                let label = self.take_pending_hostcall_result_label();
                (value, label.unwrap_or(Label::Public))
            }
        };
        let label = structural_label.join(&stored_label).join(&getter_label);
        *seen = seen.join(&label);
        Ok((value, label))
    }

    pub(super) fn copy_data_property_write(
        &mut self,
        module: Option<&Ir3Module>,
        target_id: ObjectId,
        key: RuntimePropertyKey,
        value: Value,
        use_target_set: bool,
        label: Label,
    ) -> Result<(), InterpreterError> {
        let label = label
            .join(
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
            )
            .join(&self.clone_active_execution_context_label()?);
        if use_target_set {
            self.raise_for_shaping_value(target_id, &key, &label)?;
        }
        self.join_object_mutation_label(target_id, &label)?;
        // Object.assign uses [[Set]], which can replace neither a module export
        // nor an accessor. Preserve the provenance of either, also when the
        // caller catches a refusal.
        if !use_target_set
            || !(self.is_module_namespace(target_id) || self.owns_accessor(target_id, &key))
        {
            self.set_own_runtime_property_label(target_id, &key, &label)?;
        }
        if use_target_set {
            // A backing stores properties for its original callable/native
            // value. Set must expose that value to setters and Proxy traps;
            // recovering its identity here does not invoke guest code.
            let receiver = self.prototype_value_for_link(module, Some(target_id));
            if !self.proxy_aware_set_labelled(
                module,
                target_id,
                &key,
                value,
                receiver,
                0,
                Some(&label),
            )? {
                return Err(self.refused_write(module, target_id, &key));
            }
        } else {
            self.set_object_runtime_property(target_id, key, value)?;
        }
        Ok(())
    }

    /// bd-9vouw.37: an ordinary-object operand of `+` or a template
    /// substitution converts through the observable ToPrimitive (it may define
    /// toString / valueOf / @@toPrimitive on itself or its prototype chain),
    /// which only the reentrant Tier-R path can run.
    pub(super) fn register_needs_observable_to_primitive(&self, register: u32) -> bool {
        // Borrowed peek: this runs ahead of every compact arithmetic op.
        // Functions convert through Function.prototype.toString or their own
        // `toString`/`valueOf`, and promises, generator objects and iterators
        // through theirs (own, else inherited), which only the reentrant path
        // can run.
        // A peek must see the same staged arguments as evaluation. Leave
        // missing-argument errors to the canonical ordered operand reads.
        self.read_reg_ref(register).is_ok_and(|value| {
            matches!(
                value,
                Value::Object(_)
                    | Value::Promise(_)
                    | Value::Generator(_)
                    | Value::AsyncGeneratorObject(_)
                    | Value::Iterator(_)
            ) || value.is_callable()
        })
    }

    /// bd-9vouw.37: operand registers of the numeric operators whose object
    /// operands convert through ToPrimitive with hint "number" (ES2020
    /// 12.6-12.12 ToNumeric / 7.2.13 Abstract Relational Comparison).
    pub(super) fn numeric_conversion_operands(
        instruction: &Ir3Instruction,
    ) -> Option<(u32, Option<u32>)> {
        match instruction {
            Ir3Instruction::Sub { lhs, rhs, .. }
            | Ir3Instruction::Mul { lhs, rhs, .. }
            | Ir3Instruction::Div { lhs, rhs, .. }
            | Ir3Instruction::Mod { lhs, rhs, .. }
            | Ir3Instruction::Exp { lhs, rhs, .. }
            | Ir3Instruction::Lt { lhs, rhs, .. }
            | Ir3Instruction::Lte { lhs, rhs, .. }
            | Ir3Instruction::Gt { lhs, rhs, .. }
            | Ir3Instruction::Gte { lhs, rhs, .. }
            | Ir3Instruction::BitAnd { lhs, rhs, .. }
            | Ir3Instruction::BitOr { lhs, rhs, .. }
            | Ir3Instruction::BitXor { lhs, rhs, .. }
            | Ir3Instruction::Shl { lhs, rhs, .. }
            | Ir3Instruction::Shr { lhs, rhs, .. }
            | Ir3Instruction::Ushr { lhs, rhs, .. } => Some((*lhs, Some(*rhs))),
            Ir3Instruction::UnaryNeg { src, .. }
            | Ir3Instruction::UnaryPlus { src, .. }
            | Ir3Instruction::BitNot { src, .. }
            | Ir3Instruction::Inc { src, .. }
            | Ir3Instruction::Dec { src, .. } => Some((*src, None)),
            _ => None,
        }
    }

    /// ES2020 7.2.14 Abstract Equality converts an object operand with
    /// ToPrimitive (hint "default") only when the other operand is a
    /// non-nullish primitive; object == object is identity and null /
    /// undefined never convert (bd-9vouw.37).
    pub(super) fn loose_equality_needs_to_primitive(&self, lhs: u32, rhs: u32) -> bool {
        let converts_against = |register: u32| {
            matches!(
                self.read_reg_ref(register),
                Ok(Value::Str(_)
                    | Value::Int(_)
                    | Value::Float(_)
                    | Value::Bool(_)
                    | Value::BigInt(_)
                    | Value::Symbol(_))
            )
        };
        (self.register_needs_observable_to_primitive(lhs) && converts_against(rhs))
            || (self.register_needs_observable_to_primitive(rhs) && converts_against(lhs))
    }

    /// Whether a numeric operator has an object operand, or a loose equality
    /// compares an object with a primitive; only the reentrant Tier-R path can
    /// run that conversion (bd-9vouw.37).
    /// The instructions run_loop_dispatch's Tier-R arms always return to the
    /// reentrant path for: a HostCall (but the generator prologue's, which
    /// suspends there), the for-in / for-of iterator steps, IteratorClose,
    /// ArraySlice and SpreadIntoArray.
    pub(super) fn tier_r_always_reentrant(&self, instruction: &Ir3Instruction) -> bool {
        match instruction {
            Ir3Instruction::HostCall { capability, .. } => {
                !(self.suspend_at_generator_prologue
                    && capability.0 == crate::capability::GENERATOR_PROLOGUE_CAPABILITY)
            }
            Ir3Instruction::ForInInit { .. }
            | Ir3Instruction::ForInNext { .. }
            | Ir3Instruction::ForOfInit { .. }
            | Ir3Instruction::ForOfNext { .. }
            | Ir3Instruction::IteratorClose { .. }
            | Ir3Instruction::ArraySlice { .. }
            | Ir3Instruction::SpreadIntoArray { .. } => true,
            _ => false,
        }
    }

    pub(super) fn numeric_operator_needs_to_primitive(&self, instruction: &Ir3Instruction) -> bool {
        if let Ir3Instruction::Eq { lhs, rhs, .. } | Ir3Instruction::NotEq { lhs, rhs, .. } =
            instruction
        {
            return self.loose_equality_needs_to_primitive(*lhs, *rhs);
        }
        Self::numeric_conversion_operands(instruction).is_some_and(|(lhs, rhs)| {
            self.register_needs_observable_to_primitive(lhs)
                || rhs.is_some_and(|rhs| self.register_needs_observable_to_primitive(rhs))
        })
    }

    /// Observable operand coercions must enter the canonical handler at
    /// the original IP, including within hoisted runs.
    fn compact_needs_observable_coercion(&self, compact: &CompactTier1Instruction) -> bool {
        use CompactTier1Opcode as Op;
        let needs =
            |register: u16| self.register_needs_observable_to_primitive(u32::from(register));
        match compact.opcode {
            Op::Add
            | Op::Sub
            | Op::Mul
            | Op::Div
            | Op::Mod
            | Op::Exp
            | Op::Lt
            | Op::Lte
            | Op::Gt
            | Op::Gte
            | Op::BitAnd
            | Op::BitOr
            | Op::BitXor
            | Op::Shl
            | Op::Shr
            | Op::Ushr => needs(compact.lhs) || needs(compact.rhs),
            Op::UnaryNeg | Op::UnaryPlus | Op::BitNot | Op::Inc | Op::Dec => needs(compact.lhs),
            Op::Eq | Op::NotEq => self
                .loose_equality_needs_to_primitive(u32::from(compact.lhs), u32::from(compact.rhs)),
            _ => false,
        }
    }

    /// ES2020 7.1.1 ToPrimitive with hint "number" for an operand register
    /// (bd-9vouw.37). Objects with guest conversion hooks run them, joining
    /// the methods' result label into `pending_hostcall_result_label`. An
    /// engine Date converts to its time value (Date.prototype.valueOf); other
    /// engine objects take their non-observable string form, which the
    /// numeric operator then converts with ToNumber (`[5]` -> "5" -> 5,
    /// `{}` -> "[object Object]" -> NaN).
    pub(super) fn observable_to_numeric_primitive_operand(
        &mut self,
        module: &Ir3Module,
        register: u32,
    ) -> Result<Value, InterpreterError> {
        let value = self.read_reg(register)?;
        if value.is_callable()
            || matches!(
                value,
                Value::Promise(_)
                    | Value::Generator(_)
                    | Value::AsyncGeneratorObject(_)
                    | Value::Iterator(_)
            )
        {
            // A function's own valueOf/toString, else Function.prototype.toString;
            // a promise's, generator object's or iterator's own or inherited.
            return self.coerce_runtime_primitive_with_hint(Some(module), value, "number");
        }
        let Value::Object(object_id) = value else {
            return Ok(value);
        };
        if !self.object_has_user_conversion_hook(object_id) {
            // A primitive wrapper's valueOf answers its primitive
            // (bd-9vouw.73); the operator applies ToNumber to it.
            if let Some(primitive) = self.primitive_wrapper_value(object_id).cloned() {
                if let Some(label) = self.object_mutation_labels.get(&object_id).cloned()
                    && label != Label::Public
                {
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                    self.observe_scoped_callback_result()?;
                }
                return Ok(primitive);
            }
            if let Some(time) = self
                .heap
                .get(object_id.0 as usize)
                .and_then(HeapObject::date_time)
            {
                self.observe_date_value_label(&value)?;
                return Ok(Value::Float(Float64::new(time)));
            }
            return self.engine_object_string_primitive(module, object_id);
        }
        self.coerce_runtime_primitive_with_hint(Some(module), value, "number")
    }

    /// ES2020 7.1.1 ToPrimitive for an operand register (hint "string" when
    /// `prefer_string`, else "default"). Objects with guest conversion hooks
    /// run them, joining the methods' result label into
    /// `pending_hostcall_result_label`; engine objects keep their
    /// non-observable string form; primitives pass through unchanged.
    pub(super) fn observable_to_primitive_operand(
        &mut self,
        module: &Ir3Module,
        register: u32,
        prefer_string: bool,
    ) -> Result<Value, InterpreterError> {
        let value = self.read_reg(register)?;
        // Functions, and promises, generator objects and iterators (no
        // property storage of their own), convert through their methods:
        // `gen + ''` is "[object Generator]", not "[object Object]".
        if value.is_callable()
            || matches!(
                value,
                Value::Promise(_)
                    | Value::Generator(_)
                    | Value::AsyncGeneratorObject(_)
                    | Value::Iterator(_)
            )
        {
            let hint = if prefer_string { "string" } else { "default" };
            return self.coerce_runtime_primitive_with_hint(Some(module), value, hint);
        }
        let Value::Object(object_id) = value else {
            return Ok(value);
        };
        if !self.object_has_user_conversion_hook(object_id) {
            // A primitive wrapper: valueOf answers its primitive (hint
            // "default"); toString answers its string form (hint "string").
            if let Some(primitive) = self.primitive_wrapper_value(object_id).cloned() {
                if let Some(label) = self.object_mutation_labels.get(&object_id).cloned()
                    && label != Label::Public
                {
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                    self.observe_scoped_callback_result()?;
                }
                return Ok(match primitive {
                    Value::Str(_) => primitive,
                    other if prefer_string => Value::str(self.value_to_string(&other)),
                    other => other,
                });
            }
            return self.engine_object_string_primitive(module, object_id);
        }
        let hint = if prefer_string { "string" } else { "default" };
        self.coerce_runtime_primitive_with_hint(Some(module), value, hint)
    }

    /// String form of an object with no guest conversion hook: an array runs
    /// Array.prototype.toString, i.e. the observable join, because its
    /// elements may define toString (bd-9vouw.37); other engine objects keep
    /// their established string form (plain objects "[object Object]").
    pub(super) fn engine_object_string_primitive(
        &mut self,
        module: &Ir3Module,
        object_id: ObjectId,
    ) -> Result<Value, InterpreterError> {
        self.observe_coerced_object_string_label(object_id)?;
        if self
            .heap
            .get(object_id.0 as usize)
            .is_some_and(|object| object.is_array)
        {
            return self
                .array_join_observable(module, object_id, &JsString::from(","))
                .map(Value::Str);
        }
        Ok(Value::Str(self.object_to_coerced_js_string(object_id)))
    }

    /// Whether conversion needs observable property operations: a guest
    /// `toString` / `valueOf`, an array's `join`, an `@@toPrimitive` hook,
    /// an observable `@@toStringTag`, a deleted intrinsic conversion method,
    /// or a Proxy boundary (bd-9vouw.37). A URL and a URLSearchParams always
    /// do: their own prototypes' `toString` gives the address or the query,
    /// not the "[object URL]" of the direct string form.
    pub(super) fn object_has_user_conversion_hook(&self, object_id: ObjectId) -> bool {
        if self.url_objects.contains_key(&object_id)
            || self.url_search_params.contains_key(&object_id)
        {
            return true;
        }
        let to_primitive = WellKnownSymbol::ToPrimitive.id();
        let to_string_tag = core_symbol_id(WellKnownSymbol::ToStringTag.id());
        // A Date converts through Date.prototype[@@toPrimitive]: the
        // intrinsic one is not a guest hook, so a Date keeps its
        // non-observable string form, but a Date without it converts
        // generically (OrdinaryToPrimitive reads "default" as "number")
        // (bd-9vouw.259).
        let is_date = self
            .heap
            .get(object_id.0 as usize)
            .is_some_and(|object| object.brand() == Some("Date"));
        let is_array = self
            .heap
            .get(object_id.0 as usize)
            .is_some_and(|object| object.is_array);
        // An explicit alternative prototype may omit Array.prototype's
        // conversion methods. Only its canonical link proves direct joining.
        if is_array
            && let Some(prototype) = self
                .heap
                .get(object_id.0 as usize)
                .and_then(|object| object.prototype)
            && self.builtin_prototypes.get("Array") != Some(&prototype)
        {
            return true;
        }
        // Deleting either intrinsic changes the ordinary conversion:
        // toString falls through to Object.prototype's method, while a
        // missing join selects that same intrinsic fallback.
        if is_array
            && (self.canonical_virtual_name_deleted("Array", "join")
                || self.canonical_virtual_name_deleted("Array", "toString"))
        {
            return true;
        }
        let object_prototype = self.builtin_prototypes.get("Object").copied();
        let mut reaches_object_prototype = false;
        let mut to_primitive_seen = false;
        let mut to_string_tag_seen = false;
        let mut current = Some(object_id);
        // Bound the metadata walk. An incomplete proof must use observable
        // conversion, which applies the ordinary property traversal limit.
        for _ in 0..128 {
            let Some(id) = current else {
                break;
            };
            let Some(object) = self.heap.get(id.0 as usize) else {
                break;
            };
            // This is only a metadata proof for the non-observable path.
            // Do not invoke getters or traps here: conversion performs each
            // Get once. A Proxy link can supply or revoke any method.
            if object.brand() == Some(PROXY_TYPE_TAG) {
                return true;
            }
            reaches_object_prototype |= Some(id) == object_prototype;
            // The intrinsic prototypes supply their conversion methods
            // virtually, so a stored `toString` or `valueOf` is the program's:
            // a function, or a value OrdinaryToPrimitive skips (`null`, a
            // number) and an accessor, which only the generic path reads.
            // `{ valueOf: null, toString: null } + ''` is a TypeError; the
            // engine's string form answered "[object Object]".
            // Array.prototype.toString also performs Get("join"): an own
            // or inherited override, including a non-callable value, must
            // reach that algorithm instead of the direct array join.
            if object.properties.contains_key("toString")
                || object.properties.contains_key("valueOf")
                || (is_array && object.properties.contains_key("join"))
            {
                return true;
            }
            // Virtual methods disappear through tombstones, not stored
            // properties. Unwrapping a Number/Boolean/BigInt or formatting a
            // Date directly after its method was deleted skips the surviving
            // OrdinaryToPrimitive method (or its required TypeError).
            if self.virtual_property_deletions
                && object.deleted_virtual_keys().is_some_and(|keys| {
                    keys.iter()
                        .any(|key| matches!(key.as_str(), Some("toString" | "valueOf")))
                })
            {
                return true;
            }
            // The intrinsic Object.prototype.toString performs Get of the
            // first @@toStringTag on the chain. Even without a custom
            // toString/valueOf, that Get can run guest code or throw. A data
            // property shadows inherited accessors and stays on the existing
            // non-observable path.
            if !to_string_tag_seen
                && let Some(tag) = object.properties.baseline_symbol_property(to_string_tag)
            {
                to_string_tag_seen = true;
                if matches!(tag, BaselineSymbolProperty::Accessor { .. }) {
                    return true;
                }
            }
            // The first @@toPrimitive on the chain is the one ToPrimitive
            // calls.
            if !to_primitive_seen
                && let Some(hook) = object
                    .properties
                    .baseline_symbol_property(core_symbol_id(to_primitive))
            {
                if !matches!(hook, BaselineSymbolProperty::Data(Value::BuiltinFunction(builtin))
                    if builtin.kind == BuiltinFunctionKind::DatePrototypeToPrimitive)
                {
                    return true;
                }
                to_primitive_seen = true;
            }
            current = self.observable_prototype_link(object, id);
            // %Object.prototype% is materialized on first use; until then an
            // ordinary object's default link resolves to nothing here, yet
            // its chain does reach the intrinsic's virtual conversion
            // methods. Only an explicit null prototype ends a chain without
            // them. Reading the unmaterialized link as null sent every nested
            // array through a guest toString call (a call frame per level,
            // and a fresh cycle guard), and made the result depend on whether
            // earlier code had touched Object.prototype (bd-9vouw.481).
            if current.is_none() && object_prototype.is_none() && !object.is_null_prototype {
                reaches_object_prototype = true;
            }
        }
        // A chain that ends without %Object.prototype% (`Object.create(null)`)
        // has no conversion methods at all: OrdinaryToPrimitive throws.
        if current.is_none() && !reaches_object_prototype {
            return true;
        }
        current.is_some() || (is_date && !to_primitive_seen)
    }

    /// Route an error raised while a reentrant instruction ran guest code: a
    /// guest throw unwinds to the nearest handler exactly like `throw`;
    /// anything else propagates.
    pub(super) fn route_reentrant_guest_error(
        &mut self,
        module: &Ir3Module,
        error: InterpreterError,
    ) -> Result<(), InterpreterError> {
        // Before the labels a conversion method observed are dropped.
        self.raise_for_fault(module, &error)?;
        self.clear_pending_hostcall_result_label();
        match self.route_isolated_explicit_throw(module, error)? {
            None => Ok(()),
            Some(error) => Err(error),
        }
    }

    /// ToString for a template-literal substitution that is already a
    /// primitive, or an object handled by the non-observable fallback.
    pub(super) fn template_part_js_string(&self, val: Value) -> Result<JsString, InterpreterError> {
        Ok(match val {
            Value::Str(s) => s,
            Value::Int(n) => JsString::from(n.to_string()),
            Value::BigInt(n) => JsString::from(n.as_ref()),
            Value::Float(f) => JsString::from(f.to_string()),
            Value::Bool(b) => JsString::from(if b { "true" } else { "false" }),
            Value::Null => JsString::from("null"),
            Value::Undefined => JsString::from("undefined"),
            Value::Symbol(_) => {
                return Err(InterpreterError::TypeError {
                    expected: "template literal substitution coercible to string".to_string(),
                    got: "symbol".to_string(),
                });
            }
            Value::Object(id) => self.object_to_coerced_js_string(id),
            Value::Iterator(_) | Value::Generator(_) | Value::Accessor { .. } => {
                JsString::from("[object Object]")
            }
            Value::Promise(_) => JsString::from("[object Promise]"),
            ref callable @ (Value::Function(_)
            | Value::Closure(_)
            | Value::GeneratorFunction(_)
            | Value::BuiltinFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_)) => {
                JsString::from(self.function_native_source_text(None, callable))
            }
            Value::AsyncFunctionObject(_) => JsString::from("function"),
            Value::AsyncGeneratorObject(_) => JsString::from("object"),
        })
    }

    /// bd-9vouw.279: ToPropertyKey(value) for a built-in's key argument
    /// (Object.defineProperty, getOwnPropertyDescriptor, hasOwn,
    /// hasOwnProperty, propertyIsEnumerable): an object key converts through
    /// its @@toPrimitive / toString / valueOf, which may throw. It was read
    /// with the engine's internal representation, so `[1, 2]` defined
    /// "[object#15]" instead of "1,2". Primitives come back unchanged.
    pub(super) fn coerce_to_property_key(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        if value.is_object_like() && module.is_some() {
            self.coerce_runtime_property_key(module, value)
        } else {
            Ok(value)
        }
    }

    /// Resolve observable ToPrimitive(string) hooks once. Source property names
    /// are coerced eagerly; saved assignment references defer this to PutValue.
    pub(super) fn coerce_runtime_property_key(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
    ) -> Result<Value, InterpreterError> {
        let primitive = self.coerce_runtime_primitive(module, value, true)?;
        let result = match primitive {
            Value::Str(_) | Value::Symbol(_) => primitive,
            Value::Int(number) => Value::str(ryu_js::Buffer::new().format(number as f64)),
            Value::Float(number) if number.inner().is_finite() => {
                let mut buffer = ryu_js::Buffer::new();
                Value::str(buffer.format(number.inner()))
            }
            Value::BigInt(digits) => {
                self.check_string_limit(digits.len())?;
                self.check_temporary_memory_budget((digits.len() as u64).saturating_mul(3))?;
                Value::str(digits.as_ref())
            }
            other => Value::str(self.value_to_string(&other)),
        };
        self.validate_executable_property_key(&self.executable_property_key_from_value(&result))?;
        Ok(result)
    }

    /// Shared observable ToPrimitive for property keys and array-like length.
    pub(super) fn coerce_runtime_primitive(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        prefer_string: bool,
    ) -> Result<Value, InterpreterError> {
        let hint = if prefer_string { "string" } else { "number" };
        self.coerce_runtime_primitive_with_hint(module, value, hint)
    }

    /// ES2020 7.1.1.1 OrdinaryToPrimitive(O, hint): toString then valueOf
    /// for the "string" hint (`prefer_string`), valueOf then toString
    /// otherwise; the first primitive result wins, and two object results
    /// are a TypeError. Each method's result label joins the pending one.
    pub(super) fn ordinary_to_primitive(
        &mut self,
        module: Option<&Ir3Module>,
        object_id: ObjectId,
        value: &Value,
        prefer_string: bool,
    ) -> Result<Value, InterpreterError> {
        let names = if prefer_string {
            ["toString", "valueOf"]
        } else {
            ["valueOf", "toString"]
        };
        for name in names {
            let method = self.iterator_protocol_property(
                module,
                object_id,
                &RuntimePropertyKey::String(JsString::from(name)),
                value.clone(),
            )?;
            self.observe_scoped_callback_result()?;
            if !method.is_callable() {
                continue;
            }
            let (result, label) = self.invoke_inline_method_call_with_argument_label(
                module,
                method,
                value.clone(),
                Vec::new(),
                None,
            )?;
            let label = self
                .pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(&label);
            self.replace_pending_hostcall_result_label(Some(label))?;
            self.observe_scoped_callback_result()?;
            if !result.is_object_like() {
                return Ok(result);
            }
        }
        Err(InterpreterError::TypeError {
            expected: "primitive conversion result".to_string(),
            got: "object from both conversion methods".to_string(),
        })
    }

    /// ES2020 7.1.1 ToPrimitive with an explicit hint: "string", "number" or
    /// "default" (`+` and `==`). @@toPrimitive receives the hint; without it
    /// OrdinaryToPrimitive tries toString first only for "string".
    pub(super) fn coerce_runtime_primitive_with_hint(
        &mut self,
        module: Option<&Ir3Module>,
        value: Value,
        hint: &'static str,
    ) -> Result<Value, InterpreterError> {
        let prefer_string = hint == "string";
        Ok(if value.is_object_like() {
            if let Some(object_id) =
                self.iterator_carrier_backing_id(&value, "property key object")?
            {
                let exotic_key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToPrimitive.id());
                let exotic = self.optional_callable_runtime_property(
                    module,
                    object_id,
                    &exotic_key,
                    value.clone(),
                )?;
                self.observe_scoped_callback_result()?;
                match exotic {
                    // Date.prototype[@@toPrimitive] (ES2020 20.3.4.45) is
                    // OrdinaryToPrimitive with "default" read as "string"
                    // (bd-9vouw.259).
                    Some(Value::BuiltinFunction(builtin))
                        if builtin.kind == BuiltinFunctionKind::DatePrototypeToPrimitive =>
                    {
                        self.ordinary_to_primitive(module, object_id, &value, hint != "number")?
                    }
                    Some(method) => {
                        let (result, label) = self.invoke_inline_method_call_with_argument_label(
                            module,
                            method,
                            value.clone(),
                            vec![Value::str(hint)],
                            None,
                        )?;
                        let label = self
                            .pending_hostcall_result_label
                            .as_ref()
                            .unwrap_or(&Label::Public)
                            .join(&label);
                        self.replace_pending_hostcall_result_label(Some(label))?;
                        self.observe_scoped_callback_result()?;
                        if result.is_object_like() {
                            return Err(InterpreterError::TypeError {
                                expected: "primitive from Symbol.toPrimitive".to_string(),
                                got: result.type_name().to_string(),
                            });
                        }
                        result
                    }
                    None => self.ordinary_to_primitive(module, object_id, &value, prefer_string)?,
                }
            } else if let Some(module) = module {
                // Callable and exotic carriers share observable GetMethod
                // and OrdinaryToPrimitive, including inherited accessors.
                self.exotic_to_primitive(module, value, hint)?
            } else if value.is_callable() {
                // Internal callers without a program cannot run guest hooks.
                // Preserve their existing native-function text fallback.
                Value::str(self.function_native_source_text(None, &value))
            } else {
                // No program to run a conversion method in: the builtinTag
                // Object.prototype.toString would answer.
                Value::str(Self::value_to_object_to_string_tag(&value))
            }
        } else {
            value
        })
    }

    /// ES2020 7.1.1 ToPrimitive for callable and exotic carriers. Both
    /// GetMethod(@@toPrimitive) and the ordinary fallback preserve the
    /// original receiver through own/inherited properties and accessors.
    pub(super) fn exotic_to_primitive(
        &mut self,
        module: &Ir3Module,
        value: Value,
        hint: &'static str,
    ) -> Result<Value, InterpreterError> {
        let to_primitive = RuntimePropertyKey::Symbol(WellKnownSymbol::ToPrimitive.id());
        let exotic = self.exotic_conversion_method(module, &value, &to_primitive)?;
        self.observe_scoped_callback_result()?;
        if !matches!(exotic, Value::Undefined | Value::Null) && !exotic.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable Symbol.toPrimitive or nullish".to_string(),
                got: exotic.type_name().to_string(),
            });
        }
        if exotic.is_callable() {
            let result =
                self.call_conversion_method(module, exotic, &value, vec![Value::str(hint)])?;
            if result.is_object_like() {
                return Err(InterpreterError::TypeError {
                    expected: "primitive from Symbol.toPrimitive".to_string(),
                    got: result.type_name().to_string(),
                });
            }
            return Ok(result);
        }
        self.ordinary_value_to_primitive(module, &value, hint == "string")
    }

    /// OrdinaryToPrimitive for carriers without an ObjectId. This deliberately
    /// does not read @@toPrimitive: Date's borrowed intrinsic must bypass it,
    /// including when that intrinsic is reached through a bound function.
    pub(super) fn ordinary_value_to_primitive(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        prefer_string: bool,
    ) -> Result<Value, InterpreterError> {
        let names = if prefer_string {
            ["toString", "valueOf"]
        } else {
            ["valueOf", "toString"]
        };
        for name in names {
            let method = self.exotic_conversion_method(
                module,
                value,
                &RuntimePropertyKey::String(JsString::from(name)),
            )?;
            self.observe_scoped_callback_result()?;
            if !method.is_callable() {
                continue;
            }
            let result = self.call_conversion_method(module, method, value, Vec::new())?;
            if !result.is_object_like() {
                return Ok(result);
            }
        }
        Err(InterpreterError::TypeError {
            expected: "primitive conversion result".to_string(),
            got: "object from both conversion methods".to_string(),
        })
    }

    /// Call a conversion method with `value` as `this`, joining its result
    /// label into the pending hostcall result label.
    pub(super) fn call_conversion_method(
        &mut self,
        module: &Ir3Module,
        method: Value,
        value: &Value,
        arguments: Vec<Value>,
    ) -> Result<Value, InterpreterError> {
        let (result, label) = self.invoke_inline_method_call_with_argument_label(
            Some(module),
            method,
            value.clone(),
            arguments,
            None,
        )?;
        let label = self
            .pending_hostcall_result_label
            .as_ref()
            .unwrap_or(&Label::Public)
            .join(&label);
        self.replace_pending_hostcall_result_label(Some(label))?;
        self.observe_scoped_callback_result()?;
        Ok(result)
    }

    /// ES2020 7.3.2 GetV(V, P): [[Get]] of `key` on any value, with `value`
    /// as the receiver; a primitive reads its prototype's (ToObject is not
    /// observable here). Undefined and null are a TypeError.
    pub(super) fn get_v(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        key: &RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        self.get_v_with_receiver(module, value, key, value.clone(), 0)
    }

    /// [[Get]] of `key` on any value with an explicit receiver (the `this` of
    /// a getter): an object's (Proxy-aware), a function's own and
    /// synthesized members then Function.prototype's, a primitive's
    /// prototype's. `Reflect.get(fn, key, receiver)` and the fallback of a
    /// callable proxy without a `get` trap read functions through it.
    pub(super) fn get_v_with_receiver(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        key: &RuntimePropertyKey,
        receiver: Value,
        depth: u32,
    ) -> Result<Value, InterpreterError> {
        let prototype = match value {
            Value::Object(object_id) => {
                let mut stored = self.runtime_property_label(*object_id, key);
                if let Some(storage) = self.binary_storage_label_ref(*object_id) {
                    stored = stored.join(storage);
                }
                let result = self.proxy_aware_get_runtime_property(
                    Some(module),
                    *object_id,
                    key,
                    receiver,
                    depth,
                )?;
                if stored != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(stored))?;
                }
                return Ok(result);
            }
            Value::BuiltinFunction(builtin)
                if matches!(
                    builtin.kind,
                    BuiltinFunctionKind::CallableProxy | BuiltinFunctionKind::FunctionPrototype
                ) =>
            {
                let backing = Self::builtin_function_property_object(builtin).ok_or_else(|| {
                    InterpreterError::TypeError {
                        expected: "built-in function with property storage".to_string(),
                        got: builtin.display_name().to_string(),
                    }
                })?;
                let stored = self.runtime_property_label(backing, key);
                let result = self.proxy_aware_get_runtime_property(
                    Some(module),
                    backing,
                    key,
                    receiver,
                    depth,
                )?;
                if stored != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(stored))?;
                }
                return Ok(result);
            }
            Value::Promise(_)
            | Value::Generator(_)
            | Value::AsyncGeneratorObject(_)
            | Value::Iterator(_) => {
                let backing = self.exotic_property_base(Some(module), value)?;
                return self.iterator_protocol_property_at_depth(
                    Some(module),
                    backing,
                    key,
                    receiver,
                    depth,
                );
            }
            Value::Undefined | Value::Null => {
                return Err(InterpreterError::TypeError {
                    expected: "object-coercible value".to_string(),
                    got: value.type_name().to_string(),
                });
            }
            callable if callable.is_callable() => {
                if let Some(own) =
                    self.function_own_get(module, callable, key, receiver.clone(), depth)?
                {
                    return Ok(own);
                }
                if let Some(parent) = Self::native_error_constructor_parent(callable) {
                    return self.get_v_with_receiver(
                        module,
                        &parent,
                        key,
                        receiver,
                        depth.saturating_add(1),
                    );
                }
                let prototype =
                    Self::function_intrinsic_prototype_name(callable).unwrap_or("Function");
                if prototype != "Function" {
                    self.ensure_builtin_prototype(prototype)?;
                }
                prototype
            }
            Value::Str(_) => "String",
            Value::Bool(_) => "Boolean",
            Value::BigInt(_) => "BigInt",
            Value::Symbol(_) => "Symbol",
            Value::Int(_) | Value::Float(_) => "Number",
            _ => "Object",
        };
        Ok(self
            .primitive_prototype_get(module, prototype, key, receiver)?
            .0)
    }

    /// A function's own or synthesized member `key`, as the GetProperty
    /// instruction reads it: its backing object's (own, or inherited there
    /// as a class's parent statics; a deleted `name` / `length` falls to
    /// Function.prototype), else its `name`, `length`, `prototype`, a bound
    /// function's or a standard constructor's members and Function.prototype's
    /// builtins. `None` when the read continues on its intrinsic prototype.
    pub(super) fn function_own_get(
        &mut self,
        module: &Ir3Module,
        function: &Value,
        key: &RuntimePropertyKey,
        receiver: Value,
        depth: u32,
    ) -> Result<Option<Value>, InterpreterError> {
        if let Some(backing) =
            self.authoritative_standard_constructor_backing(module, function, key)?
        {
            if self
                .heap
                .get(backing.0 as usize)
                .is_some_and(|object| object.contains_own_runtime_property(key))
            {
                return self
                    .proxy_aware_get_runtime_property(Some(module), backing, key, receiver, depth)
                    .map(Some);
            }
            let prototype = self.function_value_prototype(Some(module), function)?;
            return if matches!(prototype, Value::Null) {
                Ok(Some(Value::Undefined))
            } else {
                self.get_v_with_receiver(module, &prototype, key, receiver, depth.saturating_add(1))
                    .map(Some)
            };
        }
        if self.function_property_uses_materialized_chain(module, function, key)?
            && let Some(backing) = self.own_property_holder(Some(module), function, false)?
        {
            return self
                .proxy_aware_get_runtime_property(Some(module), backing, key, receiver, depth)
                .map(Some);
        }
        let Some(name) = key.as_str() else {
            return Ok(None);
        };
        let value = match function {
            Value::Function(index) => self.function_property_value(module, *index, name)?,
            Value::Closure(closure_id) => {
                let owner_module = self.foreign_closure_module(function, module)?;
                self.closure_property_value(
                    owner_module.as_deref().unwrap_or(module),
                    *closure_id,
                    name,
                )?
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::GeneratedFunction
                    && name == "prototype" =>
            {
                Value::Object(self.ensure_generated_function_prototype(builtin)?)
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::NativeNetFunction
                    && &*builtin.module_specifier != "builtin:TlsGetCiphers"
                    && name == "prototype" =>
            {
                Value::Object(self.native_net_function_prototype(&builtin.module_specifier)?)
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::BoundFunction =>
            {
                match self.bound_function_property(builtin, name)? {
                    Some(value) => value,
                    None => Self::function_prototype_property(name).unwrap_or(Value::Undefined),
                }
            }
            Value::BuiltinFunction(builtin)
                if name == "prototype"
                    && Self::materialized_global_prototype_name(builtin).is_some() =>
            {
                let prototype = Self::materialized_global_prototype_name(builtin)
                    .expect("checked by the guard");
                self.builtin_prototype_value(prototype)?
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::Require && name == "main" =>
            {
                self.cjs_main_module()
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::Require && name == "resolve" =>
            {
                Value::BuiltinFunction(BuiltinFunction::require_resolve(builtin))
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::RequireResolve && name == "paths" =>
            {
                self.require_resolve_paths_property(module, builtin)?
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::IntlConstructor
                    && name == "supportedLocalesOf" =>
            {
                intl::supported_locales_method(&builtin.module_specifier)
            }
            Value::BuiltinFunction(builtin)
                if Self::builtin_function_property_object(builtin).is_some() =>
            {
                let property_object =
                    Self::builtin_function_property_object(builtin).expect("checked by the guard");
                self.proxy_aware_get_runtime_property(
                    Some(module),
                    property_object,
                    key,
                    receiver,
                    depth,
                )?
            }
            Value::BuiltinFunction(builtin)
                if builtin.kind == BuiltinFunctionKind::StandardConstructor =>
            {
                self.standard_constructor_property(builtin, name)?
            }
            Value::GeneratorFunction(_) | Value::AsyncGeneratorFunction(_)
                if name == "prototype" =>
            {
                self.generator_function_prototype(module, function)?
                    .unwrap_or(Value::Undefined)
            }
            other => match name {
                "name" | "length" => self
                    .function_standard_own_value(module, other, name)?
                    .unwrap_or(Value::Undefined),
                _ => Self::function_prototype_property(name).unwrap_or(Value::Undefined),
            },
        };
        Ok((!matches!(value, Value::Undefined)).then_some(value))
    }

    /// Conversion methods use ordinary [[Get]] with the original carrier as
    /// receiver, including explicit null prototypes and observable accessors.
    pub(super) fn exotic_conversion_method(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        key: &RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        self.iterator_protocol_value_property(Some(module), value.clone(), key)
    }

    pub(super) fn require_object_coercible(value: Value) -> Result<Value, InterpreterError> {
        if matches!(value, Value::Null | Value::Undefined) {
            return Err(InterpreterError::TypeError {
                expected: error_text::NULLISH_SOURCE.to_string(),
                got: value.type_name().to_string(),
            });
        }
        Ok(value)
    }

    // -- Promise hostcall dispatch ------------------------------------------

    /// Convert a baseline `Value` that `JsValue` can express exactly:
    /// primitives other than BigInt, well-formed strings, symbols, objects and
    /// function indices. Use [`Self::promise_value`] for arbitrary values.
    pub(super) fn value_to_js_value(val: &Value) -> crate::object_model::JsValue {
        match val {
            Value::Undefined => crate::object_model::JsValue::Undefined,
            Value::Null => crate::object_model::JsValue::Null,
            Value::Bool(b) => crate::object_model::JsValue::Bool(*b),
            Value::Int(n) => crate::object_model::JsValue::Int(*n),
            Value::Float(f) => crate::object_model::JsValue::Float(f.inner().to_bits()),
            Value::Str(s) => crate::object_model::JsValue::Str(s.to_string()),
            Value::Symbol(symbol) => crate::object_model::JsValue::Symbol(*symbol),
            Value::Object(id) => {
                crate::object_model::JsValue::Object(crate::object_model::ObjectHandle(id.0))
            }
            Value::Function(idx) => crate::object_model::JsValue::Function(*idx),
            _ => crate::object_model::JsValue::Str(val.to_string()),
        }
    }

    /// Convert any `Value` for the promise subsystem without loss
    /// (bd-9vouw.69). Values `JsValue` cannot express exactly (closures,
    /// generators, iterators, promises, builtin and bound functions, BigInt,
    /// accessors, non-well-formed strings) travel as a carrier id charged to
    /// the memory budget; [`Self::js_value_to_value`] restores them.
    pub(super) fn promise_value(
        &mut self,
        value: &Value,
    ) -> Result<crate::object_model::JsValue, InterpreterError> {
        let representable = match value {
            Value::Undefined
            | Value::Null
            | Value::Bool(_)
            | Value::Int(_)
            | Value::Float(_)
            | Value::Symbol(_)
            | Value::Object(_)
            | Value::Function(_) => true,
            Value::Str(text) => text.as_str().is_some(),
            _ => false,
        };
        if representable {
            return Ok(Self::value_to_js_value(value));
        }
        let id = self.next_promise_value_carrier;
        let next = id
            .checked_add(1)
            .ok_or_else(|| InterpreterError::TypeError {
                expected: "promise value carrier capacity".to_string(),
                got: format!("carrier id {id} exhausted"),
            })?;
        self.apply_memory_component_delta(0, Self::estimate_promise_value_carrier_bytes(value))?;
        self.promise_value_carriers.insert(id, value.clone());
        self.next_promise_value_carrier = next;
        Ok(crate::object_model::JsValue::Function(id))
    }

    pub(super) fn estimate_promise_value_carrier_bytes(value: &Value) -> u64 {
        MEMORY_ESTIMATE_MAP_ENTRY_BYTES.saturating_add(Self::estimate_value_bytes(value))
    }

    pub(super) fn promise_value_carriers_memory_bytes(&self) -> u64 {
        Self::saturating_sum(
            self.promise_value_carriers
                .values()
                .map(Self::estimate_promise_value_carrier_bytes),
        )
    }

    /// Convert a promise-subsystem `JsValue` back, restoring carried values.
    pub(super) fn js_value_to_value(&self, jv: &crate::object_model::JsValue) -> Value {
        match jv {
            crate::object_model::JsValue::Undefined => Value::Undefined,
            crate::object_model::JsValue::Null => Value::Null,
            crate::object_model::JsValue::Bool(b) => Value::Bool(*b),
            crate::object_model::JsValue::Int(n) => Value::Int(*n),
            crate::object_model::JsValue::Str(s) => Value::str(s.as_str()),
            crate::object_model::JsValue::Float(bits) => {
                Value::Float(Float64::new(f64::from_bits(*bits)))
            }
            crate::object_model::JsValue::Object(handle) => Value::Object(ObjectId(handle.0)),
            crate::object_model::JsValue::Function(idx) if *idx >= PROMISE_VALUE_CARRIER_BASE => {
                self.promise_value_carriers
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| panic!("use of reclaimed promise value carrier {idx}"))
            }
            crate::object_model::JsValue::Function(idx) => Value::Function(*idx),
            crate::object_model::JsValue::Symbol(symbol) => Value::Symbol(*symbol),
        }
    }

    pub(super) fn collect_promise_combinator_inputs(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Vec<(Value, Label)>, InterpreterError> {
        if args.count == 0 {
            return Ok(Vec::new());
        }
        // Only the first argument counts: `Promise.all([1, 2], 3)` resolved
        // to `[[1, 2], 3]`.
        let iterable = self.read_reg(args.start)?;
        if let Value::Object(array_id) = iterable
            && self
                .heap
                .get(array_id.0 as usize)
                .is_some_and(|object| object.is_array)
            && !self.array_from_has_explicit_iterator(array_id)?
        {
            let values = self.array_like_values(array_id)?;
            return Ok(values
                .into_iter()
                .enumerate()
                .map(|(index, value)| (value, self.array_element_label(array_id, index)))
                .collect());
        }
        let iterator = self.init_for_of_iterator(module, iterable)?;
        let before = self.take_pending_hostcall_result_label();
        let mut inputs = Vec::new();
        let outcome = loop {
            match self.advance_for_of_iterator(module, iterator.clone()) {
                Ok(Some(value)) => {
                    let label = self.take_pending_hostcall_result_label();
                    inputs.push((value, label.unwrap_or(Label::Public)));
                }
                Ok(None) => break Ok(inputs),
                Err(error) => break Err(error),
            }
        };
        self.join_into_pending_hostcall_result_label(before)?;
        outcome
    }

    /// IterableToList of a Promise combinator's argument (ES2020 25.6.4.1
    /// steps 3-5): an ordinary array with the builtin iterator is read
    /// directly; anything else goes through the for-of protocol, so a Set, a
    /// Map's `values()`, a generator or a user iterable work, and a
    /// non-iterable is an error the caller turns into a rejection. (An
    /// object's indexed properties were read instead, so `Promise.all(set)`
    /// resolved to `[]`, and a non-object, a generator included, was a
    /// single input.)
    pub(super) fn promise_combinator_iterable_values(
        &mut self,
        module: Option<&Ir3Module>,
        iterable: Value,
    ) -> Result<Vec<Value>, InterpreterError> {
        if let Value::Object(array_id) = iterable
            && self
                .heap
                .get(array_id.0 as usize)
                .is_some_and(|object| object.is_array)
            && !self.array_from_has_explicit_iterator(array_id)?
        {
            return self.array_like_values(array_id);
        }
        let iterator = self.init_for_of_iterator(module, iterable)?;
        let mut values = Vec::new();
        while let Some(value) = self.advance_for_of_iterator(module, iterator.clone())? {
            values.push(value);
        }
        Ok(values)
    }

    /// IfAbruptRejectPromise for a combinator's iterable: a guest-visible
    /// failure (not iterable, a throwing iterator) rejects the returned
    /// promise instead of throwing; a resource refusal stays an interpreter
    /// error.
    pub(super) fn reject_promise_combinator_input(
        &mut self,
        error: InterpreterError,
        mut label: Label,
    ) -> Result<Value, InterpreterError> {
        let guest_throw = matches!(error, InterpreterError::UncaughtException { .. });
        if (!guest_throw && Self::js_catchable_error_name(&error).is_none())
            || (guest_throw && self.pending_exception.is_none())
        {
            return Err(error);
        }
        // Preserve the dispatcher's input floor and every observation made
        // while acquiring/advancing the iterator. Native TypeErrors carry no
        // pending throw slot, but their rejection still depends on those reads.
        // Join borrowed provenance before consuming a guest throw or allocating
        // its Error object, so an admission refusal leaves the source slots live.
        if let Some(context) = self.active_execution_context_label() {
            label = self.join_owned_label_with_temporary_budget(label, context)?;
        }
        if let Some(observed) = self.pending_hostcall_result_label.as_ref() {
            label = self.join_owned_label_with_temporary_budget(label, observed)?;
        }
        let thrown = if guest_throw {
            label =
                self.join_owned_label_with_temporary_budget(label, &self.pending_exception_label)?;
            match self.take_pending_exception_slot() {
                Some((thrown, _)) => thrown,
                None => return Err(error),
            }
        } else {
            self.native_error_to_thrown_value(&error)?
        };
        let reason = self.promise_value(&thrown)?;
        let promise = self.create_rejected_promise(reason, label)?;
        Ok(Value::Promise(promise.0))
    }

    #[cfg(test)]
    pub(super) fn read_array_like_values(&self, obj_id: ObjectId) -> Vec<Value> {
        self.array_like_values(obj_id)
            .expect("test array inspection failed")
    }

    pub(super) fn alloc_array_from_values(
        &mut self,
        values: &[Value],
    ) -> Result<ObjectId, InterpreterError> {
        let id = self.alloc_array_with_prototype(None)?;
        for (index, value) in values.iter().cloned().enumerate() {
            self.set_object_property(id, index.to_string(), value)?;
        }
        let length = values.len() as i64;
        self.set_object_property(id, "length".to_string(), Value::Int(length))?;
        // Update cached dense length
        let obj_index = id.0 as usize;
        let cached_length = length as u32;
        self.mutate_heap(|heap| {
            if let Some(obj) = heap.get_mut(obj_index) {
                obj.cached_dense_length = Some(cached_length);
            }
        });
        Ok(id)
    }

    pub(super) fn alloc_object_with_properties(
        &mut self,
        props: &[(&str, Value)],
    ) -> Result<ObjectId, InterpreterError> {
        let id = self.alloc_object_with_prototype(None)?;
        if !props.is_empty() {
            self.set_plain_object_properties_batch(id, props)?;
        }
        Ok(id)
    }

    /// Build the property carrier off-heap. A fresh object can start at the
    /// empty root even when other objects have mapped argument bindings.
    fn build_plain_property_batch(
        &mut self,
        object_id: Option<ObjectId>,
        props: &[(&str, Value)],
    ) -> (ObjectProperties, u32) {
        let can_use_shape = props.iter().all(|(k, v)| {
            *k != "__proto__"
                && Self::canonical_array_index_key(k).is_none()
                && !matches!(v, Value::Accessor { .. })
        });
        if !can_use_shape {
            let mut raw = OrderedStringMap::with_capacity(props.len());
            for (key, value) in props {
                raw.insert((*key).to_string(), value.clone());
            }
            return (ObjectProperties::from(raw), shape_ic::SHAPE_ID_UNVERIFIED);
        }
        let root = match object_id {
            Some(id) => self.ensure_plain_object_shape_id(id),
            None => self.shape_table.empty_plain_shape_id(),
        };
        if let Some(desc) = self.shape_table.plain_batch_descriptor(root, props) {
            let id = desc.id;
            if let Some(properties) = ObjectProperties::from_shaped_batch(desc, props) {
                return (properties, id);
            }
        }
        let mut properties = ObjectProperties::new();
        let mut shape = root;
        for (key, value) in props {
            if let Some(slot) = properties.ordinary_slot_of(key) {
                if let Err(val) = properties.overwrite_ordinary_slot_value(slot, value.clone()) {
                    properties.insert((*key).to_string(), val);
                    shape = shape_ic::SHAPE_ID_UNVERIFIED;
                }
            } else if shape != shape_ic::SHAPE_ID_UNVERIFIED
                && let Some((next, desc, _)) = self.shape_table.transition_add_property(
                    shape,
                    key,
                    dense_elems::SHAPE_FLAG_DEFAULT_DATA,
                )
                && properties.push_shaped_slot(desc, value.clone()).is_ok()
            {
                shape = next;
            } else {
                properties.insert((*key).to_string(), value.clone());
                shape = shape_ic::SHAPE_ID_UNVERIFIED;
            }
        }
        (properties, shape)
    }

    fn validate_property_batch(&self, props: &[(&str, Value)]) -> Result<(), InterpreterError> {
        for (_, value) in props {
            validate_symbol_value(&self.symbol_state, value).map_err(|got| {
                InterpreterError::TypeError {
                    expected: "resolved Symbol value".to_string(),
                    got,
                }
            })?;
        }
        Ok(())
    }

    /// Batch-install plain string properties onto a non-array, extensible,
    /// unfrozen object in a single budget check and single heap mutation pass
    /// (`bd-perf-v8-qjs-gap-closure-e3bf8.7`). Falls back to per-property
    /// `set_object_property` whenever any exotic object precondition applies.
    pub(super) fn set_plain_object_properties_batch(
        &mut self,
        object_id: ObjectId,
        props: &[(&str, Value)],
    ) -> Result<(), InterpreterError> {
        if props.is_empty() {
            return Ok(());
        }
        self.validate_property_batch(props)?;
        let heap_index = object_id.0 as usize;
        let (is_plain_empty, needs_reserve, fallback_needed) = {
            let Some(object) = self.heap.get(heap_index) else {
                return Err(InterpreterError::ObjectNotFound { id: object_id.0 });
            };
            let fallback = object.is_array
                || object.is_frozen
                || !object.extensible()
                || object.properties.has_exact_only_keys()
                || !self.mapped_argument_bindings.is_empty();
            (
                object.properties.is_plain_empty(),
                object.properties.is_empty(),
                fallback,
            )
        };
        if fallback_needed {
            for (key, value) in props {
                self.set_object_property(object_id, (*key).to_string(), value.clone())?;
            }
            return Ok(());
        }
        if is_plain_empty {
            let (properties, shape_id) = self.build_plain_property_batch(Some(object_id), props);
            let added_bytes = properties.estimated_bytes();
            let requested_bytes = self.estimated_memory_bytes.saturating_add(added_bytes);
            if self
                .memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes)
            {
                return Err(self.memory_budget_error(requested_bytes, self.heap_object_count_u32()));
            }
            self.mutate_heap(|heap| {
                if let Some(object) = heap.get_mut(heap_index) {
                    object.properties = properties;
                }
            });
            if shape_id != shape_ic::SHAPE_ID_UNVERIFIED {
                if let Some(slot) = self.heap.slot(heap_index) {
                    slot.shape_id.set(shape_id);
                }
            }
            self.estimated_memory_bytes = requested_bytes;
            self.gc_write_barrier(object_id);
            return Ok(());
        }

        // A single new name can convert every existing shaped slot to
        // dictionary storage. Repeated keys can replace or release overflow
        // cells. Stage these internal batches on a detached carrier so a
        // refused transition cannot publish properties or dirty the heap.
        let current = &self.heap[heap_index].properties;
        let previous_total_bytes = current.estimated_bytes();
        let mut next = current.clone();
        if needs_reserve {
            next.reserve_plain_keys(props.len());
        }
        for (key, value) in props {
            next.insert((*key).to_string(), value.clone());
        }
        self.apply_memory_component_delta(previous_total_bytes, next.estimated_bytes())?;
        self.mutate_heap(|heap| heap[heap_index].properties = next);
        self.gc_write_barrier(object_id);
        Ok(())
    }

    /// Admit the actual stream properties, brand and side tables together.
    /// A first pump must also fit, but its queue charges it when scheduled.
    pub(super) fn alloc_stream_object(
        &mut self,
        brand: &str,
        props: &[(&str, Value)],
        state_bytes: u64,
        pump_bytes: u64,
    ) -> Result<ObjectId, InterpreterError> {
        self.validate_property_batch(props)?;
        let (properties, shape_id) = self.build_plain_property_batch(None, props);
        let mut object = HeapObject::new_plain(properties, None, None, false);
        object.set_brand(JsString::from(brand));
        let object_bytes = Self::estimate_heap_object_bytes(&object);
        if pump_bytes != 0 {
            let requested_bytes = self
                .estimated_memory_bytes
                .saturating_add(state_bytes)
                .saturating_add(object_bytes)
                .saturating_add(pump_bytes);
            if self
                .memory_request_exceeds_budget(requested_bytes, self.config.max_total_memory_bytes)
            {
                return Err(self.memory_budget_error(
                    requested_bytes,
                    self.heap_object_count_u32().saturating_add(1),
                ));
            }
        }
        let extra_bytes = object_bytes
            .saturating_sub(MEMORY_ESTIMATE_HEAP_OBJECT_BASE_BYTES)
            .saturating_add(state_bytes);
        let id = self.alloc_plain_slot(false, extra_bytes, |heap| {
            heap.push_slot_with(|| HeapSlot::plain(object, shape_id, object_bytes));
        })?;
        self.gc_write_barrier(id);
        Ok(id)
    }

    /// A host object of kind `brand` (bd-9vouw.150) with `props`.
    pub(super) fn alloc_branded_object(
        &mut self,
        brand: &str,
        props: &[(&str, Value)],
    ) -> Result<ObjectId, InterpreterError> {
        let id = self.alloc_object_with_properties(props)?;
        self.set_object_brand(id, brand)?;
        Ok(id)
    }

    pub(super) fn build_promise_all_result(
        &mut self,
        values: Vec<crate::object_model::JsValue>,
    ) -> Result<crate::object_model::JsValue, InterpreterError> {
        let value_objs: Vec<Value> = values
            .iter()
            .map(|value| self.js_value_to_value(value))
            .collect();
        let array_id = self.alloc_array_from_values(&value_objs)?;
        Ok(Self::value_to_js_value(&Value::Object(array_id)))
    }

    pub(super) fn build_aggregate_error(
        &mut self,
        errors: Vec<crate::object_model::JsValue>,
    ) -> Result<crate::object_model::JsValue, InterpreterError> {
        let error_values: Vec<Value> = errors
            .iter()
            .map(|value| self.js_value_to_value(value))
            .collect();
        let errors_array = self.alloc_array_from_values(&error_values)?;
        self.build_aggregate_error_from_array(errors_array)
    }

    pub(super) fn build_aggregate_error_from_array(
        &mut self,
        errors_array: ObjectId,
    ) -> Result<crate::object_model::JsValue, InterpreterError> {
        // bd-9vouw.75: an AggregateError instance, as Promise.any specifies
        // (ES2021 27.2.4.3.1 step 8), not a plain object named like one.
        let prototype = self.ensure_builtin_prototype("AggregateError")?;
        let error_id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_object(
            error_id,
            NativeErrorKind::AggregateError,
            Some("All promises were rejected".into()),
            None,
        )?;
        self.set_object_property(error_id, "errors".to_string(), Value::Object(errors_array))?;
        self.set_own_property_attributes(
            error_id,
            &RuntimePropertyKey::String(JsString::from("errors")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;
        Ok(Self::value_to_js_value(&Value::Object(error_id)))
    }

    /// Count scratch ownership alongside the currently dequeued job, so even
    /// a nested memory reconciliation retains the reservation. Release it on
    /// every exit; callers must root their locals before any observable call.
    pub(super) fn with_promise_temporary_bytes<T>(
        &mut self,
        bytes: u64,
        operation: impl FnOnce(&mut Self) -> Result<T, InterpreterError>,
    ) -> Result<T, InterpreterError> {
        self.apply_memory_component_delta(0, bytes)?;
        self.promise_in_flight_task_bytes = self.promise_in_flight_task_bytes.saturating_add(bytes);
        let result = operation(self);
        self.promise_in_flight_task_bytes = self.promise_in_flight_task_bytes.saturating_sub(bytes);
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(bytes);
        result
    }

    pub(super) fn native_combinator_element(
        &self,
        combinator_id: u64,
        index: u32,
    ) -> Option<(&crate::object_model::JsValue, Option<&str>)> {
        match self.promise_combinators.get(&combinator_id)? {
            PromiseCombinatorState::All(tracker, _) => {
                tracker.values.get(&index).map(|value| (value, None))
            }
            PromiseCombinatorState::AllSettled(tracker, _) => tracker
                .outcomes
                .get(&index)
                .map(|outcome| (&outcome.value, Some(outcome.status.as_str()))),
            PromiseCombinatorState::Any(tracker, _) => {
                tracker.errors.get(&index).map(|value| (value, None))
            }
            PromiseCombinatorState::Race(_) => None,
        }
    }

    /// Materialize directly from the retained tracker. There is no cloned
    /// result map or full-length temporary vector: only one converted value,
    /// its bounded index key and an optional allSettled status coexist with
    /// the already-accounted tracker and destination heap objects.
    pub(super) fn build_native_combinator_result(
        &mut self,
        combinator_id: u64,
    ) -> Result<crate::object_model::JsValue, InterpreterError> {
        let (total, aggregate_error) = match self.promise_combinators.get(&combinator_id) {
            Some(PromiseCombinatorState::All(tracker, _)) => (tracker.total, false),
            Some(PromiseCombinatorState::AllSettled(tracker, _)) => (tracker.total, false),
            Some(PromiseCombinatorState::Any(tracker, _)) => (tracker.total, true),
            _ => {
                return Err(InterpreterError::InternalError {
                    details: "missing completed native combinator tracker".to_string(),
                });
            }
        };
        let array = self.alloc_array_with_prototype(None)?;
        for index in 0..total {
            let (value, status) = self
                .native_combinator_element(combinator_id, index)
                .expect("completed bounded tracker has every element");
            let value_bytes = match value {
                crate::object_model::JsValue::Str(text) => Self::estimate_string_bytes(text),
                crate::object_model::JsValue::Function(id) if *id >= PROMISE_VALUE_CARRIER_BASE => {
                    self.promise_value_carriers
                        .get(id)
                        .map_or(0, Self::estimate_value_bytes)
                }
                _ => 0,
            };
            let index_digits = u64::from(index.checked_ilog10().unwrap_or(0) + 1);
            let key_bytes = MEMORY_ESTIMATE_STRING_BASE_BYTES.saturating_add(index_digits.max(6));
            let status_bytes = status.map_or(0, Self::estimate_string_bytes);
            let label = self
                .promise_combinators
                .get(&combinator_id)
                .and_then(PromiseCombinatorState::element_labels)
                .and_then(|labels| labels.get(&index));
            let label_bytes = label.map_or(0, Self::estimate_label_bytes);
            let label = label.cloned();
            self.with_promise_temporary_bytes(
                value_bytes
                    .saturating_add(key_bytes)
                    .saturating_add(status_bytes)
                    .saturating_add(label_bytes),
                |core| {
                    let (value, status) = core
                        .native_combinator_element(combinator_id, index)
                        .expect("native construction invokes no guest code");
                    let value = core.js_value_to_value(value);
                    let status = status.map(|status| (Value::str(status), status == "fulfilled"));
                    // The label goes with the value itself. The list, and
                    // the entry `allSettled` makes, are new objects.
                    let (holder, key) = if let Some((status, fulfilled)) = status {
                        let entry = core.alloc_object_with_prototype(None)?;
                        core.set_object_property(entry, "status".to_string(), status)?;
                        let key = if fulfilled { "value" } else { "reason" };
                        core.set_object_property(entry, key.to_string(), value)?;
                        core.set_object_property(array, index.to_string(), Value::Object(entry))?;
                        (entry, key.to_string())
                    } else {
                        core.set_object_property(array, index.to_string(), value)?;
                        (array, index.to_string())
                    };
                    if let Some(label) = &label {
                        let key = RuntimePropertyKey::String(JsString::from(key));
                        core.set_own_runtime_property_label(holder, &key, label)?;
                        core.join_object_mutation_label(holder, label)?;
                    }
                    Ok(())
                },
            )?;
        }
        self.with_promise_temporary_bytes(Self::estimate_string_bytes("length"), |core| {
            core.set_object_property(array, "length".to_string(), Value::Int(i64::from(total)))
        })?;
        if aggregate_error {
            self.build_aggregate_error_from_array(array)
        } else {
            Ok(crate::object_model::JsValue::Object(
                crate::object_model::ObjectHandle(array.0),
            ))
        }
    }

    pub(super) fn register_combinator(
        &mut self,
        state: PromiseCombinatorState,
    ) -> Result<u64, InterpreterError> {
        let id = self.next_promise_combinator_id;
        let next_id = id
            .checked_add(1)
            .ok_or_else(|| InterpreterError::InternalError {
                details: "Promise combinator id space exhausted".to_string(),
            })?;
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let entry_bytes = Self::promise_combinator_entry_bytes(&state);
        self.promise_combinators.insert(id, state);
        self.promise_combinators_bytes = self.promise_combinators_bytes.saturating_add(entry_bytes);
        if let Err(error) = self.apply_promise_runtime_memory_delta(previous_promise_bytes) {
            self.promise_combinators.remove(&id);
            self.promise_combinators_bytes =
                self.promise_combinators_bytes.saturating_sub(entry_bytes);
            return Err(error);
        }
        self.next_promise_combinator_id = next_id;
        Ok(id)
    }

    pub(super) fn add_combinator_watcher(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        watcher: PromiseCombinatorWatcher,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        // One more watcher, and a new map entry when the promise had none.
        let added_bytes = if self.promise_combinator_watchers.contains_key(&handle) {
            Self::promise_combinator_watchers_bytes_for(1)
        } else {
            Self::promise_combinator_watcher_entry_bytes(1)
        };
        self.promise_combinator_watchers
            .entry(handle)
            .or_default()
            .push(watcher);
        self.promise_combinator_watchers_bytes = self
            .promise_combinator_watchers_bytes
            .saturating_add(added_bytes);
        if let Err(error) = self.apply_promise_runtime_memory_delta(previous_promise_bytes) {
            let remove_entry =
                if let Some(watchers) = self.promise_combinator_watchers.get_mut(&handle) {
                    watchers.pop();
                    watchers.is_empty()
                } else {
                    false
                };
            if remove_entry {
                self.promise_combinator_watchers.remove(&handle);
            }
            self.promise_combinator_watchers_bytes = self
                .promise_combinator_watchers_bytes
                .saturating_sub(added_bytes);
            return Err(error);
        }
        Ok(())
    }

    /// Register a native element in the same reaction list as ordinary
    /// `.then`, so a pending input's later settlement keeps registration order.
    /// Watchers only retain dependency ownership for fatal cleanup; they no
    /// longer settle an aggregate synchronously (bd-9vouw.295).
    pub(super) fn register_native_combinator_reaction(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        result_promise: crate::promise_model::PromiseHandle,
        watcher: PromiseCombinatorWatcher,
        label: Label,
    ) -> Result<(), InterpreterError> {
        let pending = !self.promise_is_settled(handle);
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let (next_store_bytes, next_queue_bytes) = self
            .promise_store
            .projected_then_into_memory_bytes(handle, &label, &self.event_loop.microtasks)
            .map_err(|error| InterpreterError::TypeError {
                expected: "valid combinator input promise".to_string(),
                got: error.to_string(),
            })?;
        let next_promise_bytes = previous_promise_bytes
            .saturating_sub(self.promise_store.estimated_memory_bytes())
            .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
            .saturating_add(next_store_bytes)
            .saturating_add(next_queue_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.promise_store
            .then_for_combinator(
                handle,
                result_promise,
                label,
                crate::promise_model::PromiseCombinatorReaction {
                    combinator_id: watcher.combinator_id,
                    index: watcher.index,
                },
                &mut self.event_loop.microtasks,
            )
            .expect("preflighted native combinator reaction remains valid");
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        if pending {
            self.add_combinator_watcher(handle, watcher)?;
        }
        Ok(())
    }

    pub(super) fn enqueue_native_combinator_job(
        &mut self,
        job: crate::promise_model::Microtask,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let previous_queue_bytes = self.event_loop.microtasks.estimated_memory_bytes();
        let next_queue_bytes = self
            .event_loop
            .microtasks
            .projected_enqueue_memory_bytes(&job);
        let next_promise_bytes = previous_promise_bytes
            .saturating_sub(previous_queue_bytes)
            .saturating_add(next_queue_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.event_loop.microtasks.enqueue(job);
        self.settle_projected_promise_bytes(next_promise_bytes)
    }

    pub(super) fn join_combinator_result_label(
        &mut self,
        result_promise: crate::promise_model::PromiseHandle,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        self.join_pending_promise_label(result_promise, label)
    }

    /// Join an IFC label onto a pending Promise record with exact memory
    /// preflight accounting before mutating the store.
    pub(super) fn join_pending_promise_label(
        &mut self,
        promise: crate::promise_model::PromiseHandle,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if *label == Label::Public {
            return Ok(());
        }
        let previous_store_bytes = self.promise_store.estimated_memory_bytes();
        let next_store_bytes = self
            .promise_store
            .projected_join_label_memory_bytes(promise, label)
            .map_err(|error| InterpreterError::InternalError {
                details: format!("missing pending promise for label join: {error}"),
            })?;
        self.apply_memory_component_delta(previous_store_bytes, next_store_bytes)?;
        self.promise_store
            .join_label(promise, label)
            .expect("preflighted pending promise remains valid");
        Ok(())
    }

    /// Admit both the label and the map entry before either owner changes.
    /// A native job has no guest callback, so its tracker cannot change
    /// between this preflight and the following record operation.
    pub(super) fn prepare_combinator_observation(
        &mut self,
        combinator_id: u64,
        index: u32,
        kind: crate::promise_model::ReactionKind,
        value: &crate::object_model::JsValue,
        label: &Label,
    ) -> Result<Option<u64>, InterpreterError> {
        let Some(state) = self.promise_combinators.get(&combinator_id) else {
            return Ok(None);
        };
        let Some(entry_bytes) = state.observation_memory_growth(index, kind, value) else {
            return Ok(None);
        };
        if state.records_element(kind) {
            // The label stays with the element. When the inputs settle, and
            // so when the result does, is not up to what is in them.
            let growth = entry_bytes.saturating_add(Self::element_label_bytes(label));
            self.apply_memory_component_delta(0, growth)?;
            return Ok(Some(growth));
        }
        let result_promise = state.result_promise();
        let previous_store_bytes = self.promise_store.estimated_memory_bytes();
        let next_store_bytes = self
            .promise_store
            .projected_join_label_memory_bytes(result_promise, label)
            .map_err(|error| InterpreterError::InternalError {
                details: format!("missing native combinator result: {error}"),
            })?;
        self.apply_memory_component_delta(
            previous_store_bytes,
            next_store_bytes.saturating_add(entry_bytes),
        )?;
        self.promise_store
            .join_label(result_promise, label)
            .expect("preflighted combinator result remains valid");
        Ok(Some(entry_bytes))
    }

    /// A refused native job must not strand an aggregate or leave a partially
    /// admitted tracker behind. Reuse the allocation-free fatal Promise walk;
    /// queued element jobs become inert when their tracker is removed.
    pub(super) fn terminally_reject_native_combinator(
        &mut self,
        result_promise: crate::promise_model::PromiseHandle,
        job_label: &Label,
    ) {
        let recorded = self
            .promise_combinators
            .values()
            .filter(|state| state.result_promise() == result_promise)
            .filter_map(PromiseCombinatorState::element_labels)
            .flat_map(BTreeMap::values)
            .max_by_key(|label| label.level());
        let job_label = match recorded {
            Some(label) if label.level() > job_label.level() => label,
            _ => job_label,
        };
        let label = self
            .promise_store
            .get(result_promise)
            .map(|record| {
                if record.label.level() > job_label.level() {
                    Self::terminal_async_failure_label(&record.label)
                } else {
                    Self::terminal_async_failure_label(job_label)
                }
            })
            .unwrap_or_else(|_| Self::terminal_async_failure_label(job_label));
        if let Ok(epoch) = self
            .promise_store
            .terminally_reject_without_jobs(result_promise, &label)
        {
            self.close_terminal_async_promise_dependencies(epoch, &label);
        }
        self.estimated_memory_bytes = self.recompute_base_estimated_memory_bytes();
    }

    pub(super) fn remove_combinator_and_watchers(
        &mut self,
        combinator_id: u64,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let removed_state = self.promise_combinators.remove(&combinator_id);
        if let Some(state) = &removed_state {
            self.promise_combinators_bytes = self
                .promise_combinators_bytes
                .saturating_sub(Self::promise_combinator_entry_bytes(state));
        }
        let mut removed_watcher_bytes = 0u64;
        self.promise_combinator_watchers.retain(|_, watchers| {
            let before = watchers.len();
            watchers.retain(|watcher| watcher.combinator_id != combinator_id);
            let kept = !watchers.is_empty();
            removed_watcher_bytes = removed_watcher_bytes.saturating_add(if kept {
                Self::promise_combinator_watchers_bytes_for(before - watchers.len())
            } else {
                Self::promise_combinator_watcher_entry_bytes(before)
            });
            kept
        });
        self.promise_combinator_watchers_bytes = self
            .promise_combinator_watchers_bytes
            .saturating_sub(removed_watcher_bytes);
        drop(removed_state);
        self.apply_promise_runtime_memory_delta(previous_promise_bytes)?;
        Ok(())
    }

    pub(super) fn create_promise(
        &mut self,
    ) -> Result<crate::promise_model::PromiseHandle, InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let handle = self.promise_store.create();
        if let Err(error) = self.apply_promise_runtime_memory_delta(previous_promise_bytes) {
            let rolled_back = self.promise_store.rollback_last_created(handle);
            debug_assert!(rolled_back, "fresh Promise creation must be rollback-safe");
            return Err(error);
        }
        Ok(handle)
    }

    pub(super) fn rollback_fresh_promise(&mut self, handle: crate::promise_model::PromiseHandle) {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        if self.promise_store.rollback_last_created(handle) {
            let released_bytes =
                previous_promise_bytes.saturating_sub(self.promise_runtime_memory_bytes());
            self.estimated_memory_bytes =
                self.estimated_memory_bytes.saturating_sub(released_bytes);
        }
    }

    pub(super) fn remove_pending_promise_at_execution_boundary(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        self.promise_store
            .remove_pending_at_execution_boundary(handle)
            .map_err(|error| InterpreterError::InternalError {
                details: format!(
                    "owned pending Promise {handle} could not be removed at execution boundary: {error}"
                ),
            })?;
        let released_bytes =
            previous_promise_bytes.saturating_sub(self.promise_runtime_memory_bytes());
        self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released_bytes);
        Ok(())
    }

    pub(super) fn create_fulfilled_promise(
        &mut self,
        value: crate::object_model::JsValue,
        label: Label,
    ) -> Result<crate::promise_model::PromiseHandle, InterpreterError> {
        let handle = self.create_promise()?;
        if let Err(error) = self.fulfill_promise(handle, value, label) {
            self.rollback_fresh_promise(handle);
            return Err(error);
        }
        Ok(handle)
    }

    pub(super) fn create_rejected_promise(
        &mut self,
        reason: crate::object_model::JsValue,
        label: Label,
    ) -> Result<crate::promise_model::PromiseHandle, InterpreterError> {
        let handle = self.create_promise()?;
        if let Err(error) = self.reject_promise(handle, reason, label) {
            self.rollback_fresh_promise(handle);
            return Err(error);
        }
        Ok(handle)
    }

    pub(super) fn register_promise_then(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        on_fulfilled: Option<crate::closure_model::ClosureHandle>,
        on_rejected: Option<crate::closure_model::ClosureHandle>,
        label: Label,
    ) -> Result<crate::promise_model::PromiseHandle, InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let (next_store_bytes, next_queue_bytes) = self
            .promise_store
            .projected_then_memory_bytes(handle, &label, &self.event_loop.microtasks)
            .map_err(|error| InterpreterError::TypeError {
                expected: "valid promise handle".to_string(),
                got: error.to_string(),
            })?;
        let next_promise_bytes = next_store_bytes
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        let result = self
            .promise_store
            .then(
                handle,
                on_fulfilled,
                on_rejected,
                label,
                &mut self.event_loop.microtasks,
            )
            .expect("preflighted Promise.then mutation must remain valid");
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        Ok(result)
    }

    /// [`Self::register_promise_then`] into an existing result promise
    /// (bd-9vouw.137), with the same exact memory preflight.
    pub(super) fn register_promise_then_into(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        on_fulfilled: Option<crate::closure_model::ClosureHandle>,
        on_rejected: Option<crate::closure_model::ClosureHandle>,
        result_promise: crate::promise_model::PromiseHandle,
        label: Label,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let (next_store_bytes, next_queue_bytes) = self
            .promise_store
            .projected_then_into_memory_bytes(handle, &label, &self.event_loop.microtasks)
            .map_err(|error| InterpreterError::TypeError {
                expected: "valid promise handle".to_string(),
                got: error.to_string(),
            })?;
        let next_promise_bytes = next_store_bytes
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.promise_store
            .then_into(
                handle,
                on_fulfilled,
                on_rejected,
                result_promise,
                label,
                &mut self.event_loop.microtasks,
            )
            .expect("preflighted Promise.then mutation must remain valid");
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        Ok(())
    }

    /// An await's internal reaction promise (`register_promise_then_for_await`)
    /// exists only as the key of its resumption context. Once the context is
    /// consumed and the awaiting code resumed, nothing can observe it; left
    /// pending it stayed a collector root forever, one record per `await`
    /// (bd-9vouw.57). Remove it, releasing its exact charge. A carrier that
    /// is no longer pending (cancellation settles it) is left to the
    /// collector.
    pub(super) fn release_await_carrier(&mut self, carrier: crate::promise_model::PromiseHandle) {
        let before = self.promise_runtime_memory_bytes();
        if self
            .promise_store
            .remove_pending_at_execution_boundary(carrier)
            .is_ok()
        {
            let released = before.saturating_sub(self.promise_runtime_memory_bytes());
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(released);
        }
    }

    pub(super) fn register_promise_then_for_await(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        label: crate::ifc_artifacts::Label,
    ) -> Result<crate::promise_model::PromiseHandle, InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let (next_store_bytes, next_queue_bytes) = self
            .promise_store
            .projected_then_memory_bytes(handle, &label, &self.event_loop.microtasks)
            .map_err(|error| InterpreterError::TypeError {
                expected: "valid promise handle".to_string(),
                got: error.to_string(),
            })?;
        let next_promise_bytes = next_store_bytes
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        let result = self
            .promise_store
            .then_for_await(handle, label, &mut self.event_loop.microtasks)
            .expect("preflighted await reaction mutation must remain valid");
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        Ok(result)
    }

    pub(super) fn fulfill_promise(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        value: crate::object_model::JsValue,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let (next_store_bytes, next_queue_bytes) = self
            .promise_store
            .projected_fulfill_memory_bytes(handle, &value, &label, &self.event_loop.microtasks)
            .map_err(|e| InterpreterError::TypeError {
                expected: "pending promise".to_string(),
                got: e.to_string(),
            })?;
        let next_promise_bytes = next_store_bytes
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.promise_store
            .fulfill(handle, value, label, &mut self.event_loop.microtasks)
            .expect("preflighted Promise fulfillment must remain valid");
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        self.release_settled_combinator_watchers(handle);
        Ok(())
    }

    pub(super) fn reject_promise(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
        reason: crate::object_model::JsValue,
        label: crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        // Which reaction runs, and whether an `await` throws, now depends on
        // whatever labelled the rejection.
        self.raise_run_label(&label)?;
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let (next_store_bytes, next_queue_bytes) = self
            .promise_store
            .projected_reject_memory_bytes(handle, &reason, &label, &self.event_loop.microtasks)
            .map_err(|e| InterpreterError::TypeError {
                expected: "pending promise".to_string(),
                got: e.to_string(),
            })?;
        let next_promise_bytes = next_store_bytes
            .saturating_add(
                self.event_loop
                    .estimated_memory_bytes()
                    .saturating_sub(self.event_loop.microtasks.estimated_memory_bytes())
                    .saturating_add(next_queue_bytes),
            )
            .saturating_add(self.promise_combinators_memory_bytes())
            .saturating_add(self.promise_combinator_watchers_memory_bytes())
            .saturating_add(self.promise_in_flight_task_bytes);
        self.apply_memory_component_delta(previous_promise_bytes, next_promise_bytes)?;
        self.promise_store
            .reject(handle, reason, label, &mut self.event_loop.microtasks)
            .expect("preflighted Promise rejection must remain valid");
        self.settle_projected_promise_bytes(next_promise_bytes)?;
        self.release_settled_combinator_watchers(handle);
        Ok(())
    }

    /// Settlement already queued native reactions together with `.then`
    /// callbacks. Transfer dependency ownership to those jobs without running
    /// the aggregate, allocating result objects, or taking a cascade snapshot.
    pub(super) fn release_settled_combinator_watchers(
        &mut self,
        handle: crate::promise_model::PromiseHandle,
    ) {
        if let Some(watchers) = self.promise_combinator_watchers.remove(&handle) {
            let bytes = Self::promise_combinator_watcher_entry_bytes(watchers.len());
            self.promise_combinator_watchers_bytes =
                self.promise_combinator_watchers_bytes.saturating_sub(bytes);
            self.estimated_memory_bytes = self.estimated_memory_bytes.saturating_sub(bytes);
        }
    }

    pub(super) fn update_combinator_fulfillment(
        &mut self,
        module: Option<&Ir3Module>,
        combinator_id: u64,
        index: u32,
        value: &crate::object_model::JsValue,
        label: &crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        let Some(growth) = self.prepare_combinator_observation(
            combinator_id,
            index,
            crate::promise_model::ReactionKind::Fulfill,
            value,
            label,
        )?
        else {
            return Ok(());
        };
        // Record only an admitted retained payload. Terminal materialization
        // borrows this tracker instead of cloning the whole aggregate. The
        // record grows the tracker by exactly the admitted `growth`.
        let mut resolution = None;
        if let Some(state) = self.promise_combinators.get_mut(&combinator_id) {
            self.promise_combinators_bytes = self.promise_combinators_bytes.saturating_add(growth);
            match state {
                PromiseCombinatorState::All(tracker, labels) => {
                    Self::keep_element_label(labels, index, label);
                    if tracker.record_fulfillment(index, value.clone()) {
                        tracker.mark_settled();
                        resolution = Some((tracker.result_promise, true));
                    }
                }
                PromiseCombinatorState::AllSettled(tracker, labels) => {
                    Self::keep_element_label(labels, index, label);
                    if tracker.record_fulfillment(index, value.clone()) {
                        resolution = Some((tracker.result_promise, true));
                    }
                }
                PromiseCombinatorState::Race(tracker) => {
                    if tracker.try_settle() {
                        resolution = Some((tracker.result_promise, false));
                    }
                }
                PromiseCombinatorState::Any(tracker, _) => {
                    tracker.mark_settled();
                    resolution = Some((tracker.result_promise, false));
                }
            }
        }
        if let Some((handle, materialize)) = resolution {
            let label_bytes = Self::estimate_label_bytes(
                &self
                    .promise_store
                    .get(handle)
                    .expect("native result exists")
                    .label,
            );
            let direct_value_bytes = if materialize {
                0
            } else {
                crate::promise_model::estimate_js_value_memory_bytes(value)
            };
            self.with_promise_temporary_bytes(
                label_bytes.saturating_add(direct_value_bytes),
                |core| {
                    let label = core
                        .promise_store
                        .get(handle)
                        .expect("native construction invokes no guest code")
                        .label
                        .clone();
                    let value = if materialize {
                        core.build_native_combinator_result(combinator_id)?
                    } else {
                        value.clone()
                    };
                    core.resolve_native_combinator_result(module, handle, value, label, materialize)
                },
            )?;
            self.remove_combinator_and_watchers(combinator_id)?;
        }
        Ok(())
    }

    fn keep_element_label(labels: &mut ElementLabels, index: u32, label: &Label) {
        if *label != Label::Public {
            labels.insert(index, label.clone());
        }
    }

    pub(super) fn update_combinator_rejection(
        &mut self,
        module: Option<&Ir3Module>,
        combinator_id: u64,
        index: u32,
        reason: &crate::object_model::JsValue,
        label: &crate::ifc_artifacts::Label,
    ) -> Result<(), InterpreterError> {
        let Some(growth) = self.prepare_combinator_observation(
            combinator_id,
            index,
            crate::promise_model::ReactionKind::Reject,
            reason,
            label,
        )?
        else {
            return Ok(());
        };
        let mut resolution = None;
        if let Some(state) = self.promise_combinators.get_mut(&combinator_id) {
            // The record grows the tracker by exactly the admitted `growth`.
            self.promise_combinators_bytes = self.promise_combinators_bytes.saturating_add(growth);
            match state {
                PromiseCombinatorState::All(tracker, _) => {
                    tracker.mark_settled();
                    resolution = Some((tracker.result_promise, false, false));
                }
                PromiseCombinatorState::AllSettled(tracker, labels) => {
                    Self::keep_element_label(labels, index, label);
                    if tracker.record_rejection(index, reason.clone()) {
                        resolution = Some((tracker.result_promise, true, true));
                    }
                }
                PromiseCombinatorState::Race(tracker) => {
                    if tracker.try_settle() {
                        resolution = Some((tracker.result_promise, false, false));
                    }
                }
                PromiseCombinatorState::Any(tracker, labels) => {
                    Self::keep_element_label(labels, index, label);
                    if tracker.record_rejection(index, reason.clone()) {
                        tracker.mark_settled();
                        resolution = Some((tracker.result_promise, true, false));
                    }
                }
            }
        }
        if let Some((handle, materialize, fulfill)) = resolution {
            let label_bytes = Self::estimate_label_bytes(
                &self
                    .promise_store
                    .get(handle)
                    .expect("native result exists")
                    .label,
            );
            let direct_value_bytes = if materialize {
                0
            } else {
                crate::promise_model::estimate_js_value_memory_bytes(reason)
            };
            self.with_promise_temporary_bytes(
                label_bytes.saturating_add(direct_value_bytes),
                |core| {
                    let label = core
                        .promise_store
                        .get(handle)
                        .expect("native construction invokes no guest code")
                        .label
                        .clone();
                    let value = if materialize {
                        core.build_native_combinator_result(combinator_id)?
                    } else {
                        reason.clone()
                    };
                    if fulfill {
                        core.resolve_native_combinator_result(module, handle, value, label, true)
                    } else {
                        core.reject_promise(handle, value, label)
                    }
                },
            )?;
            self.remove_combinator_and_watchers(combinator_id)?;
        }
        Ok(())
    }

    pub(super) fn dispatch_promise_combinator(
        &mut self,
        kind: PromiseCombinatorKind,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        // Which list was given. Every input has a label of its own.
        let label = self
            .join_arg_range_label(RegRange {
                count: args.count.min(1),
                ..args
            })?
            .join(&self.clone_active_execution_context_label()?)
            .join(
                self.pending_hostcall_result_label
                    .as_ref()
                    .unwrap_or(&Label::Public),
            );
        let mut inputs = match self.collect_promise_combinator_inputs(module, args) {
            Ok(inputs) => inputs,
            Err(error) => {
                let held = self.join_arg_range_with_object_mutation_label(args)?;
                return self.reject_promise_combinator_input(error, label.join(&held));
            }
        };
        // Which promise or thenable it waits for decides when it settles.
        for (input, chosen) in &inputs {
            if *chosen != Label::Public && self.may_settle_later(input) {
                self.raise_run_label(chosen)?;
            }
        }
        // Each element goes through PromiseResolve (ES2020 25.6.4.1.1 step
        // 8.i, Promise.resolve): a thenable becomes a promise that adopts it
        // (bd-9vouw.174). This runs before the rollback snapshot below: a
        // `then` getter is guest code whose effects stay.
        for (input, chosen) in &mut inputs {
            if matches!(input, Value::Object(_)) {
                let handle = self.create_promise()?;
                let element = std::mem::replace(input, Value::Promise(handle.0));
                self.resolve_promise_with_value(module, handle, element, label.join(chosen))?;
            }
        }
        for (input, _) in &inputs {
            if let Value::Promise(handle) = input {
                // The combinator observes every input's rejection, as the
                // spec's `then` on each input would, including inputs after
                // the one that settles it: all of them are handled (bd-xzemw).
                self.promise_store
                    .mark_rejection_handled(crate::promise_model::PromiseHandle(*handle))
                    .map_err(|error| InterpreterError::TypeError {
                        expected: "promise".to_string(),
                        got: error.to_string(),
                    })?;
            }
        }

        let previous_estimated_bytes = self.estimated_memory_bytes;
        let promise_snapshot_bytes = self.promise_runtime_memory_bytes();
        self.apply_memory_component_delta(0, promise_snapshot_bytes)?;
        let previous_store = self.promise_store.clone();
        let previous_event_loop = self.event_loop.clone();
        let previous_combinators = self.promise_combinators.clone();
        let previous_watchers = self.promise_combinator_watchers.clone();
        let previous_combinator_bytes = (
            self.promise_combinators_bytes,
            self.promise_combinator_watchers_bytes,
        );
        let previous_combinator_id = self.next_promise_combinator_id;
        let previous_heap_len = self.heap.len();

        let result = self.dispatch_promise_combinator_inputs(kind, inputs, label);
        if result.is_err() {
            self.promise_store = previous_store;
            self.event_loop = previous_event_loop;
            self.promise_combinators = previous_combinators;
            self.promise_combinator_watchers = previous_watchers;
            (
                self.promise_combinators_bytes,
                self.promise_combinator_watchers_bytes,
            ) = previous_combinator_bytes;
            self.next_promise_combinator_id = previous_combinator_id;
            self.rollback_heap_to_len(previous_heap_len);
            self.estimated_memory_bytes = previous_estimated_bytes;
        } else {
            drop(previous_store);
            drop(previous_event_loop);
            drop(previous_combinators);
            drop(previous_watchers);
            self.estimated_memory_bytes = self
                .estimated_memory_bytes
                .saturating_sub(promise_snapshot_bytes);
        }
        result
    }

    pub(super) fn dispatch_promise_combinator_inputs(
        &mut self,
        kind: PromiseCombinatorKind,
        inputs: Vec<(Value, Label)>,
        label: Label,
    ) -> Result<Value, InterpreterError> {
        let total = inputs.len() as u32;
        let result_promise = self.create_promise()?;
        self.join_combinator_result_label(result_promise, &label)?;

        match kind {
            PromiseCombinatorKind::All | PromiseCombinatorKind::AllSettled if total == 0 => {
                let empty = self.build_promise_all_result(Vec::new())?;
                self.fulfill_promise(result_promise, empty, label)?;
                return Ok(Value::Promise(result_promise.0));
            }
            PromiseCombinatorKind::Any if total == 0 => {
                let aggregate = self.build_aggregate_error(Vec::new())?;
                self.reject_promise(result_promise, aggregate, label)?;
                return Ok(Value::Promise(result_promise.0));
            }
            PromiseCombinatorKind::Race if total == 0 => {
                return Ok(Value::Promise(result_promise.0));
            }
            _ => {}
        }

        let state = match kind {
            PromiseCombinatorKind::All => {
                let tracker = crate::promise_model::PromiseAllTracker {
                    result_promise,
                    values: BTreeMap::new(),
                    total,
                    resolved_count: 0,
                    settled: false,
                };
                PromiseCombinatorState::All(tracker, ElementLabels::new())
            }
            PromiseCombinatorKind::AllSettled => {
                let tracker = crate::promise_model::PromiseAllSettledTracker {
                    result_promise,
                    outcomes: BTreeMap::new(),
                    total,
                    settled_count: 0,
                };
                PromiseCombinatorState::AllSettled(tracker, ElementLabels::new())
            }
            PromiseCombinatorKind::Race => {
                PromiseCombinatorState::Race(crate::promise_model::PromiseRaceTracker {
                    result_promise,
                    settled: false,
                })
            }
            PromiseCombinatorKind::Any => {
                let tracker = crate::promise_model::PromiseAnyTracker {
                    result_promise,
                    errors: BTreeMap::new(),
                    total,
                    rejected_count: 0,
                    settled: false,
                };
                PromiseCombinatorState::Any(tracker, ElementLabels::new())
            }
        };

        let combinator_id = self.register_combinator(state)?;

        for (index, (input, own)) in inputs.into_iter().enumerate() {
            let index = index as u32;
            let label = label.join(&own);
            match input {
                Value::Promise(handle) => {
                    let promise_handle = crate::promise_model::PromiseHandle(handle);
                    self.register_native_combinator_reaction(
                        promise_handle,
                        result_promise,
                        PromiseCombinatorWatcher {
                            combinator_id,
                            index,
                        },
                        label,
                    )?;
                }
                other => {
                    let js_val = self.promise_value(&other)?;
                    self.enqueue_native_combinator_job(
                        crate::promise_model::Microtask::PromiseCombinator {
                            combinator: crate::promise_model::PromiseCombinatorReaction {
                                combinator_id,
                                index,
                            },
                            kind: crate::promise_model::ReactionKind::Fulfill,
                            argument: js_val,
                            result_promise,
                            label,
                        },
                    )?;
                }
            }
        }

        Ok(Value::Promise(result_promise.0))
    }

    pub(super) fn promise_reaction_handler_from_value(
        &mut self,
        value: Value,
        role: &str,
    ) -> Result<Option<crate::closure_model::ClosureHandle>, InterpreterError> {
        match value {
            Value::Undefined | Value::Null => Ok(None),
            Value::Closure(closure_id) => {
                self.closures.get(closure_id as usize).ok_or_else(|| {
                    InterpreterError::TypeError {
                        expected: format!("valid Promise reaction {role} closure"),
                        got: format!("closure#{closure_id} not found"),
                    }
                })?;
                Ok(Some(crate::closure_model::ClosureHandle(closure_id)))
            }
            Value::Function(function_index) => {
                let closure_id = u32::try_from(self.closures.len()).map_err(|_| {
                    InterpreterError::TypeError {
                        expected: "closure table capacity".to_string(),
                        got: format!("exceeded u32::MAX ({})", self.closures.len()),
                    }
                })?;
                let previous_closure_bytes = self.closures_memory_bytes();
                self.closures.push(ClosureValue {
                    function_index,
                    captured_env: Vec::new(),
                });
                if let Some(origin) = self.current_module_specifier.clone() {
                    self.closure_module_origins.insert(closure_id, origin);
                }
                if let Some(handle) = self.active_generated_function_artifact {
                    self.closure_generated_function_artifacts
                        .insert(closure_id, handle);
                }
                if let Err(err) = self.apply_closures_memory_delta(previous_closure_bytes) {
                    self.closures.pop();
                    self.remove_closure_program_provenance(closure_id);
                    return Err(err);
                }
                Ok(Some(crate::closure_model::ClosureHandle(closure_id)))
            }
            Value::GeneratorFunction(_)
            | Value::AsyncFunction(_)
            | Value::AsyncGeneratorFunction(_)
            | Value::BuiltinFunction(_) => {
                Ok(Some(self.register_promise_reaction_callable(value)?))
            }
            _ => Ok(None),
        }
    }

    /// Register a callable Promise reaction handler that has no closure-table
    /// backing (a builtin such as `console.log`, or an async/generator
    /// function object). The callable is retained in
    /// `promise_reaction_callables` under a synthetic handle id at or above
    /// [`PROMISE_REACTION_CALLABLE_BASE`]; `execute_promise_reaction_handler`
    /// resolves such ids back to the stored callee (bd-sxh8o.1).
    pub(super) fn register_promise_reaction_callable(
        &mut self,
        callable: Value,
    ) -> Result<crate::closure_model::ClosureHandle, InterpreterError> {
        if self.closures.len() >= PROMISE_REACTION_CALLABLE_BASE as usize {
            return Err(InterpreterError::TypeError {
                expected: "closure table below the reaction-callable id base".to_string(),
                got: format!("{} closures", self.closures.len()),
            });
        }
        let id = self.next_promise_reaction_callable_id;
        if id == u32::MAX {
            return Err(InterpreterError::TypeError {
                expected: "Promise reaction callable id capacity".to_string(),
                got: "exhausted synthetic reaction-callable id space".to_string(),
            });
        }
        let previous_bytes = self.promise_reaction_callables_memory_bytes();
        self.promise_reaction_callables.insert(id, callable);
        if let Err(error) = self.apply_memory_component_delta(
            previous_bytes,
            self.promise_reaction_callables_memory_bytes(),
        ) {
            self.promise_reaction_callables.remove(&id);
            return Err(error);
        }
        self.next_promise_reaction_callable_id = id.saturating_add(1);
        Ok(crate::closure_model::ClosureHandle(id))
    }

    pub(super) fn promise_reaction_arg(
        &self,
        args: RegRange,
        offset: u32,
    ) -> Result<Option<Value>, InterpreterError> {
        if args.count <= offset {
            return Ok(None);
        }
        let register =
            args.start
                .checked_add(offset)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        Ok(Some(self.read_reg(register)?))
    }

    /// Arm `value` as the pending guest exception and return the error that
    /// unwinds to the nearest handler, exactly like a `throw` statement.
    pub(super) fn throw_guest_value(
        &mut self,
        value: Value,
        label: Label,
    ) -> Result<InterpreterError, InterpreterError> {
        let description = self.uncaught_exception_description(&value);
        self.replace_pending_abrupt_slots(Some((value, label)), None)?;
        Ok(InterpreterError::UncaughtException { value: description })
    }

    /// Reaction handlers for `promise.finally(onFinally)`: a callable
    /// onFinally is wrapped in the Then Finally / Catch Finally steps; a
    /// non-callable one passes the settlement through unchanged (ES2020
    /// 25.6.5.3; bd-9vouw.39 — this used to be `then(onFinally, onFinally)`,
    /// which swallowed rejections).
    pub(super) fn promise_finally_handlers(
        &mut self,
        on_finally: Option<Value>,
        constructor: Value,
    ) -> Result<
        (
            Option<crate::closure_model::ClosureHandle>,
            Option<crate::closure_model::ClosureHandle>,
        ),
        InterpreterError,
    > {
        let Some(on_finally) = on_finally.filter(Value::is_callable) else {
            return Ok((None, None));
        };
        let holder = self.alloc_object_with_properties(&[
            ("__onFinally", on_finally),
            ("__constructor", constructor),
        ])?;
        let then_finally = self.promise_reaction_handler_from_value(
            Value::BuiltinFunction(BuiltinFunction::bound_to(
                BuiltinFunctionKind::PromiseThenFinally,
                holder,
            )),
            "onFinally",
        )?;
        let catch_finally = self.promise_reaction_handler_from_value(
            Value::BuiltinFunction(BuiltinFunction::bound_to(
                BuiltinFunctionKind::PromiseCatchFinally,
                holder,
            )),
            "onFinally",
        )?;
        Ok((then_finally, catch_finally))
    }

    /// ES2020 25.6.5.3 step 3: SpeciesConstructor(promise, %Promise%), which
    /// Then Finally and Catch Finally resolve onFinally's result with
    /// (bd-9vouw.349). %Promise% for an undefined `constructor` or an
    /// undefined or null @@species; a TypeError for a non-object
    /// `constructor` or a species that is not a constructor.
    pub(super) fn promise_finally_species_constructor(
        &mut self,
        module: &Ir3Module,
        promise: &Value,
    ) -> Result<Value, InterpreterError> {
        let intrinsic = Value::BuiltinFunction(BuiltinFunction::standard_constructor("Promise"));
        let constructor = self.get_v(
            module,
            promise,
            &RuntimePropertyKey::String(JsString::from("constructor")),
        )?;
        if matches!(constructor, Value::Undefined) {
            return Ok(intrinsic);
        }
        if !constructor.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined promise constructor".to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        let species = self.species_of_constructor(module, &constructor)?;
        if matches!(species, Value::Undefined | Value::Null) {
            return Ok(intrinsic);
        }
        if !self.is_constructible_value(&species) {
            return Err(InterpreterError::TypeError {
                expected: "constructor @@species for a promise".to_string(),
                got: species.type_name().to_string(),
            });
        }
        Ok(species)
    }

    /// A property of the engine-owned holder a Promise.prototype.finally step
    /// is bound to (bd-9vouw.39).
    pub(super) fn promise_finally_bound_property(
        &self,
        builtin: &BuiltinFunction,
        name: &str,
    ) -> Result<Value, InterpreterError> {
        builtin
            .bound_object
            .and_then(|holder| self.heap.get(holder as usize))
            .and_then(|holder| holder.properties.get(name).cloned())
            .ok_or_else(|| InterpreterError::InternalError {
                details: format!("Promise.prototype.finally step lost its bound {name}"),
            })
    }

    /// ES2020 25.6.5.3.1 Then Finally / 25.6.5.3.2 Catch Finally: call
    /// onFinally() with no arguments (a throw from it rejects the chain),
    /// resolve its result with PromiseResolve(C, result) for the
    /// SpeciesConstructor C taken when finally was called, and return
    /// Invoke(that promise, "then", «thunk»), where the thunk returns the
    /// original value or throws the original reason. The `then` call, the
    /// C construction and their jobs are observable (bd-9vouw.349): a
    /// promise result was chained internally, past its own `then`, and any
    /// other result passed the settlement through at once.
    pub(super) fn promise_finally_step(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        // Guest code runs while native locals hold values: no collection
        // until this returns.
        self.gc_nested_request = None;
        let settlement = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let on_finally = self.promise_finally_bound_property(builtin, "__onFinally")?;
        let constructor = self.promise_finally_bound_property(builtin, "__constructor")?;
        let fulfilled = builtin.kind == BuiltinFunctionKind::PromiseThenFinally;
        let result =
            self.invoke_inline_method_call(Some(module), on_finally, Value::Undefined, Vec::new())?;
        let label = self
            .pending_hostcall_result_label
            .clone()
            .unwrap_or(Label::Public);
        let promise = self.promise_resolve_with_constructor(module, constructor, result, label)?;
        let carrier = self.alloc_object_with_properties(&[("__value", settlement)])?;
        let thunk = Value::BuiltinFunction(BuiltinFunction::bound_to(
            if fulfilled {
                BuiltinFunctionKind::PromiseFinallyValueThunk
            } else {
                BuiltinFunctionKind::PromiseFinallyThrower
            },
            carrier,
        ));
        let then = self.get_v(
            module,
            &promise,
            &RuntimePropertyKey::String(JsString::from("then")),
        )?;
        if !then.is_callable() {
            return Err(InterpreterError::TypeError {
                expected: "callable then of the promise onFinally's result resolves to".to_string(),
                got: then.type_name().to_string(),
            });
        }
        self.invoke_inline_method_call(Some(module), then, promise, vec![thunk])
    }

    pub(super) fn dispatch_promise_reaction_builtin(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        receiver: Option<Value>,
        kind: PromiseReactionKind,
    ) -> Result<Value, InterpreterError> {
        let receiver = receiver.unwrap_or(Value::Undefined);
        // ES2020 25.6.5.3 step 3: finally takes SpeciesConstructor(this,
        // %Promise%) before it reads `then` (bd-9vouw.349).
        let mut finally_constructor = None;
        // ES2020 25.6.5.1 / 25.6.5.3: catch and finally are
        // Invoke(this, "then", ...), so a thenable `this`, or a promise
        // whose `then` was replaced, runs that `then`; only a promise with
        // the intrinsic `then` takes the native path below. Both demanded
        // a promise (bd-9vouw.274).
        if matches!(
            kind,
            PromiseReactionKind::Catch | PromiseReactionKind::Finally
        ) {
            if matches!(kind, PromiseReactionKind::Finally) && !receiver.is_object_like() {
                return Err(InterpreterError::TypeError {
                    expected: "object receiver for Promise.prototype.finally".to_string(),
                    got: receiver.type_name().to_string(),
                });
            }
            if matches!(receiver, Value::Undefined | Value::Null) {
                return Err(InterpreterError::type_error(format!(
                    "Cannot read properties of {} (reading 'then')",
                    receiver.type_name()
                )));
            }
            // Guest code (a `then` getter, a user `then`) runs while native
            // locals hold values: no collection until this returns.
            self.gc_nested_request = None;
            if matches!(kind, PromiseReactionKind::Finally) {
                finally_constructor =
                    Some(self.promise_finally_species_constructor(module, &receiver)?);
            }
            let then = self.get_v(
                module,
                &receiver,
                &RuntimePropertyKey::String(JsString::from("then")),
            )?;
            let intrinsic = matches!(receiver, Value::Promise(_))
                && matches!(&then, Value::BuiltinFunction(builtin)
                    if builtin.kind == BuiltinFunctionKind::PromiseThen);
            if !intrinsic {
                if !then.is_callable() {
                    return Err(InterpreterError::not_a_function(&then));
                }
                let handler = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let arguments = match kind {
                    PromiseReactionKind::Catch => vec![Value::Undefined, handler],
                    _ if handler.is_callable() => {
                        let constructor = finally_constructor.clone().unwrap_or(Value::Undefined);
                        let holder = self.alloc_object_with_properties(&[
                            ("__onFinally", handler),
                            ("__constructor", constructor),
                        ])?;
                        vec![
                            Value::BuiltinFunction(BuiltinFunction::bound_to(
                                BuiltinFunctionKind::PromiseThenFinally,
                                holder,
                            )),
                            Value::BuiltinFunction(BuiltinFunction::bound_to(
                                BuiltinFunctionKind::PromiseCatchFinally,
                                holder,
                            )),
                        ]
                    }
                    _ => vec![handler.clone(), handler],
                };
                return self.invoke_inline_method_call(Some(module), then, receiver, arguments);
            }
        }
        // ES2020 25.6.5.4 steps 3-4 (and catch/finally through then): the
        // result comes from SpeciesConstructor(promise, %Promise%).
        let species_result = if matches!(receiver, Value::Promise(_)) {
            self.promise_species_result(module, &receiver)?
        } else {
            None
        };
        let handle = match receiver {
            Value::Promise(h) => crate::promise_model::PromiseHandle(h),
            other => {
                let method = match kind {
                    PromiseReactionKind::Then => "then",
                    PromiseReactionKind::Catch => "catch",
                    PromiseReactionKind::Finally => "finally",
                };
                return Err(InterpreterError::TypeError {
                    expected: format!("promise receiver for Promise.prototype.{method}"),
                    got: other.type_name().to_string(),
                });
            }
        };
        let label = self.join_arg_range_label(args)?.join(
            self.pending_hostcall_result_label
                .as_ref()
                .unwrap_or(&Label::Public),
        );
        let (on_fulfilled, on_rejected) = match kind {
            PromiseReactionKind::Then => {
                let on_fulfilled = match self.builtin_arg(args, 0)? {
                    Some(value) => {
                        self.promise_reaction_handler_from_value(value, "onFulfilled")?
                    }
                    None => None,
                };
                let on_rejected = match self.builtin_arg(args, 1)? {
                    Some(value) => self.promise_reaction_handler_from_value(value, "onRejected")?,
                    None => None,
                };
                (on_fulfilled, on_rejected)
            }
            PromiseReactionKind::Catch => {
                let on_rejected = match self.builtin_arg(args, 0)? {
                    Some(value) => self.promise_reaction_handler_from_value(value, "onRejected")?,
                    None => None,
                };
                (None, on_rejected)
            }
            // ES2020 25.6.5.3: a callable onFinally is wrapped so it runs with
            // no arguments and the original settlement passes through; a
            // non-callable one passes the settlement through unchanged
            // (bd-9vouw.39; this was `then(onFinally, onFinally)`, which
            // swallowed rejections).
            PromiseReactionKind::Finally => {
                let on_finally = self.builtin_arg(args, 0)?;
                let constructor = finally_constructor.clone().unwrap_or_else(|| {
                    Value::BuiltinFunction(BuiltinFunction::standard_constructor("Promise"))
                });
                self.promise_finally_handlers(on_finally, constructor)?
            }
        };
        Ok(match species_result {
            Some(capability) => match Self::capability_native_promise(&capability) {
                Some(result) => {
                    self.register_promise_then_into(
                        handle,
                        on_fulfilled,
                        on_rejected,
                        result,
                        label,
                    )?;
                    Value::Promise(result.0)
                }
                // NewPromiseReactionJob calls the actual capability within
                // this reaction job. An intermediate Promise would add a turn
                // and assimilate thenables before a custom resolve sees them.
                None => self.register_promise_capability_reaction(
                    handle,
                    on_fulfilled,
                    on_rejected,
                    capability,
                    label,
                )?,
            },
            None => Value::Promise(
                self.register_promise_then(handle, on_fulfilled, on_rejected, label)?
                    .0,
            ),
        })
    }

    /// bd-9vouw.137: the capability of then/catch/finally on `promise` when
    /// SpeciesConstructor(promise, %Promise%) is not %Promise%:
    /// NewPromiseCapability of the species (bd-9vouw.282: any constructor).
    /// `None` keeps %Promise%: `constructor` undefined or %Promise%, or a
    /// species that is undefined, null or %Promise%. A non-object
    /// `constructor` or a species that is not a constructor is a TypeError.
    pub(super) fn promise_species_result(
        &mut self,
        module: &Ir3Module,
        promise: &Value,
    ) -> Result<Option<promise_capability::PromiseCapabilityRecord>, InterpreterError> {
        let constructor = self.get_v(
            module,
            promise,
            &RuntimePropertyKey::String(JsString::from("constructor")),
        )?;
        if matches!(constructor, Value::Undefined) {
            return Ok(None);
        }
        if !constructor.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined promise constructor".to_string(),
                got: constructor.type_name().to_string(),
            });
        }
        let species = self.species_of_constructor(module, &constructor)?;
        if matches!(species, Value::Undefined | Value::Null)
            || Self::is_intrinsic_promise_constructor(&species)
        {
            return Ok(None);
        }
        if !self.is_constructible_value(&species) {
            return Err(InterpreterError::TypeError {
                expected: "constructor @@species for a promise".to_string(),
                got: species.type_name().to_string(),
            });
        }
        self.new_promise_capability_record(module, species, vec![promise.clone()])
            .map(Some)
    }

    /// Dispatch a `promise:*` hostcall to the internal promise subsystem.
    ///
    /// Supported capabilities:
    /// - `promise:constructor` — create a pending promise, return its handle.
    /// - `promise:resolve` — resolve a promise or create a pre-resolved one.
    ///   arg0 = promise handle (or value to wrap), arg1 = value.
    /// - `promise:reject` — reject a promise or create a pre-rejected one.
    ///   arg0 = promise handle (or reason), arg1 = reason.
    /// - `promise:then` — register .then(onFulfilled, onRejected).
    ///   arg0 = promise handle value.
    /// - `promise:catch` — sugar for .then(undefined, onRejected).
    ///   arg0 = promise handle value.
    /// - `promise:finally` — register a finally handler.
    ///   arg0 = promise handle value.
    /// - `promise:all` — create a Promise.all aggregate.
    /// - `promise:race` — create a Promise.race aggregate.
    /// - `promise:allSettled` — create a Promise.allSettled aggregate.
    /// - `promise:any` — create a Promise.any aggregate.
    pub(super) fn dispatch_promise_hostcall(
        &mut self,
        cap: &str,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        let timestamp_ns = self.instructions_executed;
        let args_hash = self.hostcall_arguments_hash(args);
        let outcome = self.dispatch_promise_hostcall_inner(cap, args, module);
        self.record_hostcall_telemetry(cap, args, timestamp_ns, args_hash, &outcome);
        outcome
    }

    /// Dispatch a CommonJS `require` and emit exactly one completeness-aware
    /// telemetry record for both success and failure.
    pub(super) fn dispatch_require_hostcall(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        self.dispatch_require_hostcall_from(args, module, &mut LoadedFrom::Host)
    }

    pub(super) fn dispatch_require_hostcall_from(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
        loaded_from: &mut LoadedFrom,
    ) -> Result<Value, InterpreterError> {
        let args_hash = self.hostcall_arguments_hash(args);
        let outcome = self.dispatch_require_hostcall_inner(args, module, loaded_from);
        // Module evaluation can recursively complete another module hostcall.
        // Record in completion order so nested records remain timestamp-
        // monotonic while retaining deterministic instruction-clock time.
        let timestamp_ns = self.instructions_executed;
        self.record_hostcall_telemetry("module:require", args, timestamp_ns, args_hash, &outcome);
        outcome
    }

    /// Bind a require value to its executing module. Guest strings only
    /// match trusted origin metadata and never choose a different referrer.
    pub(super) fn create_require(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let origin = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let Value::Str(origin) = origin else {
            return Err(InterpreterError::TypeError {
                expected: "createRequire origin string for the current module".to_string(),
                got: origin.type_name().to_string(),
            });
        };
        let origin = origin.as_str().ok_or_else(|| InterpreterError::TypeError {
            expected: "well-formed createRequire origin string".to_string(),
            got: "unpaired UTF-16 surrogate".to_string(),
        })?;
        let invalid_origin = || InterpreterError::TypeError {
            expected: "createRequire origin equal to the current module URL or absolute filename"
                .to_string(),
            got: "unregistered or different module origin".to_string(),
        };
        let id = self
            .current_module_specifier
            .as_deref()
            .ok_or_else(invalid_origin)?;
        let location = self
            .module_source_location(id)
            .filter(|location| location.matches_create_require_origin(origin))
            .ok_or_else(invalid_origin)?;
        let referrer = if self.module_resolver.is_some() {
            id
        } else {
            location.filename.to_str().ok_or_else(invalid_origin)?
        };
        // Each factory call is a distinct function, including its .resolve
        // and user-defined properties. The existing builtin identity and GC
        // traversal already include bound_object; dispatch still uses only
        // the captured module_specifier. Ordinary CJS require keeps None.
        let holder_bytes = Self::estimate_heap_object_bytes(&HeapObject::new());
        let referrer_len = referrer.len();
        let mut require = self.construct_require_builtin(referrer, holder_bytes)?;
        self.run_pre_allocation_hook(module, AllocKind::Function, referrer_len)?;
        require.bound_object = Some(self.alloc_object_with_prototype(None)?.0);
        Ok(Value::BuiltinFunction(require))
    }

    /// `require.resolve(request)` (bd-9vouw.199): the filename `require` would
    /// load (within the module root), the request itself for a core module
    /// (as Node returns 'fs' and 'node:fs'), or a catchable MODULE_NOT_FOUND
    /// Error (bd-9vouw.188). Packages probe optional dependencies with it
    /// (`try { require.resolve('x') } catch {}`); it was undefined. The
    /// `options` argument and `require.resolve.paths` are not supported.
    /// The own property is materialized once so mutation, deletion and
    /// reflection agree with ordinary reads. Its callable keeps the resolver's
    /// original module authority even when detached or called with another this.
    pub(super) fn require_resolve_paths_property(
        &mut self,
        module: &Ir3Module,
        resolve: &BuiltinFunction,
    ) -> Result<Value, InterpreterError> {
        let function = Value::BuiltinFunction(resolve.clone());
        let backing = self
            .ensure_function_own_property_object(module, &function)?
            .ok_or_else(|| InterpreterError::InternalError {
                details: "require.resolve has no function property backing".to_string(),
            })?;
        self.proxy_aware_get_runtime_property(
            Some(module),
            backing,
            &RuntimePropertyKey::from("paths"),
            function,
            0,
        )
    }

    fn require_resolve_get(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        key: RuntimePropertyKey,
    ) -> Result<Value, InterpreterError> {
        let value = self.get_v(module, value, &key)?;
        self.observe_scoped_callback_result()?;
        Ok(value)
    }

    /// Node's path loops compare their index with each newly read length.
    /// This deliberately does not snapshot the length or apply ToLength.
    fn require_resolve_path_index_in_bounds(
        &mut self,
        module: &Ir3Module,
        paths: &Value,
        index: u64,
    ) -> Result<bool, InterpreterError> {
        self.json_charge_work()?;
        let length = self.require_resolve_get(module, paths, RuntimePropertyKey::from("length"))?;
        let primitive = self.coerce_runtime_primitive(Some(module), length, false)?;
        self.observe_scoped_callback_result()?;
        let length = if let Value::BigInt(digits) = &primitive {
            digits.parse::<f64>().unwrap_or_else(|_| {
                if digits.starts_with('-') {
                    f64::NEG_INFINITY
                } else {
                    f64::INFINITY
                }
            })
        } else {
            Self::coerce_to_float(&primitive).ok_or_else(|| InterpreterError::TypeError {
                expected: "numeric search-path length".to_string(),
                got: primitive.type_name().to_string(),
            })?
        };
        Ok((index as f64) < length)
    }

    fn require_resolve_path_string(
        &mut self,
        value: Value,
        scratch: &mut u64,
    ) -> Result<String, InterpreterError> {
        let Value::Str(path) = value else {
            return Err(self.throw_path_arg_type_error("paths[i]", "string", &value));
        };
        let path = Self::utf8_module_specifier(&path)?;
        let bytes =
            Self::estimate_string_bytes(path).saturating_add(std::mem::size_of::<String>() as u64);
        self.json_reserve_temporary(bytes)?;
        *scratch = scratch.saturating_add(bytes);
        Ok(path.to_string())
    }

    fn require_resolve_search_paths(
        &mut self,
        module: &Ir3Module,
        options: Value,
        relative: bool,
        scratch: &mut u64,
    ) -> Result<RequireResolveSearchPaths, InterpreterError> {
        // Node ignores primitive and callable options. Getter results are
        // native temporaries across subsequent arbitrary guest callbacks.
        if !options.is_object_like() || options.is_callable() {
            return Ok(RequireResolveSearchPaths::Default);
        }
        self.gc_nested_request = None;
        let first =
            self.require_resolve_get(module, &options, RuntimePropertyKey::from("paths"))?;
        let is_array = match first {
            Value::Object(object) => self.generic_is_array(object)?,
            _ => false,
        };
        if !is_array {
            let second =
                self.require_resolve_get(module, &options, RuntimePropertyKey::from("paths"))?;
            if matches!(second, Value::Undefined) {
                return Ok(RequireResolveSearchPaths::Default);
            }
            let invalid =
                self.require_resolve_get(module, &options, RuntimePropertyKey::from("paths"))?;
            return Err(self.throw_buffer_node_error(
                "TypeError",
                "ERR_INVALID_ARG_VALUE",
                format!(
                    "The argument 'options.paths' is invalid. Received {}",
                    invalid.type_name()
                ),
            ));
        }
        if relative {
            let paths =
                self.require_resolve_get(module, &options, RuntimePropertyKey::from("paths"))?;
            return Ok(RequireResolveSearchPaths::Relative(paths));
        }
        let mut directories = Vec::new();
        let mut index = 0;
        loop {
            let paths =
                self.require_resolve_get(module, &options, RuntimePropertyKey::from("paths"))?;
            if !self.require_resolve_path_index_in_bounds(module, &paths, index)? {
                break;
            }
            let paths =
                self.require_resolve_get(module, &options, RuntimePropertyKey::from("paths"))?;
            let path = self.require_resolve_get(
                module,
                &paths,
                RuntimePropertyKey::from(index.to_string().as_str()),
            )?;
            directories.push(self.require_resolve_path_string(path, scratch)?);
            index += 1;
        }
        Ok(RequireResolveSearchPaths::Directories(directories))
    }

    /// Observe Array.prototype.join(paths, "\\0") without retaining a cache
    /// key: the native loader reauthorizes every lookup and owns no Node path
    /// cache. Generic Get/ToLength/ToString preserve proxies and conversion
    /// callbacks; reading a guest-owned "join" property would be incorrect.
    fn require_resolve_observe_join(
        &mut self,
        module: &Ir3Module,
        paths: &Value,
    ) -> Result<(), InterpreterError> {
        let length = self.require_resolve_get(module, paths, RuntimePropertyKey::from("length"))?;
        let primitive = self.coerce_runtime_primitive(Some(module), length, false)?;
        self.observe_scoped_callback_result()?;
        let number =
            Self::coerce_to_float(&primitive).ok_or_else(|| InterpreterError::TypeError {
                expected: "array length convertible to a number".to_string(),
                got: primitive.type_name().to_string(),
            })?;
        let length = if number.is_nan() {
            0
        } else {
            number.trunc().clamp(0.0, 9_007_199_254_740_991.0) as u64
        };
        for index in 0..length {
            self.json_charge_work()?;
            let value = self.require_resolve_get(
                module,
                paths,
                RuntimePropertyKey::from(index.to_string().as_str()),
            )?;
            if value.is_nullish() {
                continue;
            }
            let primitive = self.coerce_runtime_primitive(Some(module), value, true)?;
            self.observe_scoped_callback_result()?;
            if matches!(primitive, Value::Symbol(_)) {
                return Err(Self::symbol_to_string_error());
            }
        }
        Ok(())
    }

    /// A relative request first observes the intrinsic join used by Node's
    /// lookup key, then probes lazily. In particular a successful early root
    /// does not validate or reread later roots.
    fn require_resolve_relative_paths(
        &mut self,
        module: &Ir3Module,
        specifier: &str,
        paths: Value,
        scratch: &mut u64,
    ) -> Result<Value, InterpreterError> {
        let missing = || InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason: ModuleResolutionFailureReason::ModuleNotFound,
        };
        if !paths.is_truthy() {
            return Err(missing());
        }
        let length =
            self.require_resolve_get(module, &paths, RuntimePropertyKey::from("length"))?;
        if matches!(length, Value::Int(0))
            || matches!(length, Value::Float(number) if number.inner() == 0.0)
        {
            return Err(missing());
        }
        self.require_resolve_observe_join(module, &paths)?;
        let mut index = 0;
        while self.require_resolve_path_index_in_bounds(module, &paths, index)? {
            let path = self.require_resolve_get(
                module,
                &paths,
                RuntimePropertyKey::from(index.to_string().as_str()),
            )?;
            let path = self.require_resolve_path_string(path, scratch)?;
            match self.require_resolve_filename(specifier, Some(std::slice::from_ref(&path))) {
                Err(InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::ModuleNotFound,
                    ..
                }) => {}
                outcome => return outcome,
            }
            index += 1;
        }
        Err(missing())
    }

    /// Ancestor expansion retains normalized roots, deduplication keys and
    /// candidate probes simultaneously. Its peak is quadratic in path depth,
    /// so admit the complete aggregate before any resolver constructs it.
    /// The reservation also spans a policy callback and result materialization.
    fn reserve_require_search_expansion(
        &mut self,
        specifier: &str,
        paths: Option<&[String]>,
    ) -> Result<u64, InterpreterError> {
        if node_builtin_specifier(specifier).is_some() {
            return Ok(0);
        }
        let path_depth = |path: &str| {
            path.bytes()
                .filter(|byte| matches!(*byte, b'/' | b'\\'))
                .count() as u64
                + 1
        };
        let mut base_bytes = 0_u64;
        let mut base_depth = 0_u64;
        for base in [
            self.current_module_specifier.as_deref(),
            self.module_resolver
                .as_ref()
                .map(|installed| installed.resolver.entry_referrer()),
            self.config.module_root.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            base_bytes = base_bytes.max(base.len() as u64);
            base_depth = base_depth.max(path_depth(base));
        }
        if let Some(root) = self.config.canonical_module_root.as_ref() {
            base_bytes = base_bytes.max((root.as_os_str().len() as u64).saturating_mul(3));
            base_depth = base_depth.max(root.components().count() as u64);
        }
        let relative = crate::module_resolver::is_commonjs_relative_specifier(specifier);
        let specifier_depth = path_depth(specifier);
        let estimate = |path: &str| {
            let depth = base_depth
                .saturating_add(path_depth(path))
                .saturating_add(1);
            let directories = if relative { 1 } else { depth };
            // Containment may walk every missing ancestor for each directory.
            // A relative request has one output root but still pays that walk.
            let candidate_depth = depth.saturating_add(specifier_depth);
            let candidate_bytes = base_bytes
                .saturating_add(path.len() as u64)
                .saturating_add(specifier.len() as u64)
                .saturating_add(64)
                .saturating_add(std::mem::size_of::<String>() as u64);
            // Two retained directory copies plus normalization, candidate
            // probes, metadata/error copies and their collection entries.
            (
                directories
                    .saturating_mul(candidate_bytes)
                    .saturating_mul(16),
                directories
                    .saturating_mul(candidate_depth)
                    .saturating_mul(16),
            )
        };
        // The original caller's scope remains relevant for self references
        // and private imports even when the explicit list is empty.
        let (mut bytes, mut work) = estimate("");
        if let Some(paths) = paths {
            for path in paths {
                let (path_bytes, path_work) = estimate(path);
                bytes = bytes.saturating_add(path_bytes);
                work = work.saturating_add(path_work);
            }
        }
        self.json_reserve_temporary(bytes)?;
        let outcome = (|| {
            for _ in 0..work {
                self.json_charge_work()?;
            }
            Ok(())
        })();
        if let Err(error) = outcome {
            self.json_release_temporary(bytes);
            return Err(error);
        }
        Ok(bytes)
    }

    fn require_resolve_filename(
        &mut self,
        specifier: &str,
        paths: Option<&[String]>,
    ) -> Result<Value, InterpreterError> {
        let Some(paths) = paths else {
            // Preserve the original metadata contract for existing adapters.
            return self.require_resolve_filename_inner(specifier, None);
        };
        let reserved = self.reserve_require_search_expansion(specifier, Some(paths))?;
        let outcome = self.require_resolve_filename_inner(specifier, Some(paths));
        self.json_release_temporary(reserved);
        outcome
    }

    /// A metadata-only lookup: no source read, parse, evaluation or cache
    /// insertion. Search hints never replace the captured requesting module.
    fn require_resolve_filename_inner(
        &mut self,
        specifier: &str,
        paths: Option<&[String]>,
    ) -> Result<Value, InterpreterError> {
        if self.module_resolver.is_some() {
            let resolved = self.resolve_installed_module_metadata_from_paths(
                specifier,
                ImportStyle::Require,
                paths,
            )?;
            let metadata = &resolved.module.metadata;
            if metadata.provenance.kind == ModuleSourceKind::BuiltIn {
                let canonical = metadata.provenance.origin.as_str();
                let name = if node_builtin_specifier(specifier) == Some(canonical) {
                    specifier
                } else {
                    canonical
                };
                return Ok(Value::str(name));
            }
            let filename = self.module_filename_view(&metadata.id);
            self.check_temporary_memory_budget(Self::estimate_string_bytes(filename))?;
            return Ok(Value::str(filename));
        }
        if node_builtin_specifier(specifier).is_some() {
            return Ok(Value::str(specifier));
        }
        if is_node_core_module_specifier(specifier) {
            return Err(InterpreterError::ModuleResolutionFailed {
                specifier: specifier.to_string(),
                reason: ModuleResolutionFailureReason::ModuleNotFound,
            });
        }
        let resolved = match paths {
            Some(paths) => self.resolve_require_specifier_from_paths(specifier, paths),
            None => self.resolve_require_specifier(specifier),
        }?;
        Ok(Value::str(resolved))
    }

    pub(super) fn require_resolve(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation = self.begin_property_observation(args.start..end)?;
        let mut scratch = 0;
        let outcome = (|| {
            let request = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
            let Value::Str(request) = request else {
                return Err(self.throw_path_arg_type_error("request", "string", &request));
            };
            let specifier = Self::utf8_module_specifier(&request)?;
            let outcome = if node_builtin_specifier(specifier).is_some() {
                // Core requests do not inspect options, including hostile getters.
                self.require_resolve_filename(specifier, None)
            } else {
                let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                match self.require_resolve_search_paths(
                    module,
                    options,
                    crate::module_resolver::is_commonjs_relative_specifier(specifier),
                    &mut scratch,
                )? {
                    RequireResolveSearchPaths::Default => {
                        self.require_resolve_filename(specifier, None)
                    }
                    RequireResolveSearchPaths::Directories(paths) => {
                        self.require_resolve_filename(specifier, Some(&paths))
                    }
                    RequireResolveSearchPaths::Relative(paths) => {
                        self.require_resolve_relative_paths(module, specifier, paths, &mut scratch)
                    }
                }
            };
            match outcome {
                Err(InterpreterError::ModuleResolutionFailed { reason, .. }) => {
                    self.require_failure(module, args.start, request.as_ref(), &reason)
                }
                outcome => outcome,
            }
        })();
        self.json_release_temporary(scratch);
        self.finish_property_read_observation(observation, outcome)
    }

    pub(super) fn require_resolve_paths(
        &mut self,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let request = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let Value::Str(request) = request else {
            return Err(self.throw_path_arg_type_error("request", "string", &request));
        };
        let specifier = Self::utf8_module_specifier(&request)?;
        let reserved = self.reserve_require_search_expansion(specifier, None)?;
        let outcome = (|| {
            let paths = if let Some(installed) = self.module_resolver.as_ref() {
                let request = ModuleRequest::new(specifier, ImportStyle::Require)
                    .with_referrer(
                        self.current_module_specifier
                            .as_deref()
                            .unwrap_or_else(|| installed.resolver.entry_referrer()),
                    )
                    .with_compatibility_mode(CompatibilityMode::NodeCompat);
                installed
                    .resolver
                    .require_lookup_paths(&request, &installed.context)
                    .map_err(|error| InterpreterError::ModuleLoweringFailed {
                        specifier: specifier.to_string(),
                        error: format!("closed-world module lookup paths refused: {error}"),
                    })?
            } else if node_builtin_specifier(specifier).is_some() {
                None
            } else {
                Some(self.require_lookup_directories(specifier)?)
            };
            let Some(paths) = paths else {
                return Ok(Value::Null);
            };
            let bytes = paths.iter().fold(0_u64, |bytes, path| {
                bytes
                    .saturating_add(Self::estimate_string_bytes(path))
                    .saturating_add(std::mem::size_of::<Value>() as u64)
            });
            self.json_reserve_temporary(bytes)?;
            let outcome = (|| {
                let values = paths.into_iter().map(Value::str).collect::<Vec<_>>();
                Ok(Value::Object(self.alloc_array_from_values(&values)?))
            })();
            self.json_release_temporary(bytes);
            outcome
        })();
        self.json_release_temporary(reserved);
        outcome
    }

    /// Synchronous URL resolution is metadata only. The callable has already
    /// installed its defining module's identity; neither its receiver nor an
    /// optional second argument can replace that authority or its URL base.
    pub(super) fn import_meta_resolve(
        &mut self,
        module: Option<&Ir3Module>,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let argument = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        let primitive = self.coerce_runtime_primitive(module, argument, true)?;
        if matches!(primitive, Value::Symbol(_)) {
            return Err(Self::symbol_to_string_error());
        }
        self.check_temporary_memory_budget(self.url_value_to_string_upper_bound(&primitive))?;
        let request = match primitive {
            Value::Str(request) => request,
            value => JsString::from(self.value_to_string(&value)),
        };
        let specifier = Self::utf8_module_specifier(&request)?;
        if self.module_resolver.is_some() {
            let resolved =
                match self.resolve_installed_module_metadata(specifier, ImportStyle::Import) {
                    Ok(resolved) => resolved,
                    Err(InterpreterError::ModuleResolutionFailed { reason, .. }) => {
                        return Err(self.throw_module_resolution_failure(
                            request.as_ref(),
                            &reason,
                            ImportStyle::Import,
                        ));
                    }
                    Err(error) => return Err(error),
                };
            let metadata = &resolved.module.metadata;
            let url = match &metadata.target {
                ModuleMetadataTarget::AbsoluteUrl(url) => url.as_str(),
                ModuleMetadataTarget::SourceUrl => self
                    .module_resolver
                    .as_ref()
                    .and_then(|installed| installed.resolver.source_location(&metadata.id))
                    .map(|location| location.url.as_str())
                    .ok_or_else(|| InterpreterError::InternalError {
                        details: "authorized URL metadata lost its source location".to_string(),
                    })?,
                ModuleMetadataTarget::Filename => {
                    return Err(InterpreterError::InternalError {
                        details: "filename metadata escaped URL-purpose validation".to_string(),
                    });
                }
            };
            self.check_temporary_memory_budget(Self::estimate_string_bytes(url))?;
            return Ok(Value::str(url));
        }
        match self.resolve_import_meta_url(specifier) {
            Ok(url) => {
                self.check_temporary_memory_budget(Self::estimate_string_bytes(&url))?;
                Ok(Value::str(url))
            }
            Err(InterpreterError::ModuleResolutionFailed { reason, .. }) => Err(self
                .throw_module_resolution_failure(request.as_ref(), &reason, ImportStyle::Import)),
            Err(error) => Err(error),
        }
    }

    pub(super) fn dispatch_require_hostcall_inner(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
        loaded_from: &mut LoadedFrom,
    ) -> Result<Value, InterpreterError> {
        let spec_val = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        let specifier = match spec_val {
            Value::Str(specifier) if specifier.is_empty() => {
                let message = "The argument 'id' must be a non-empty string. Received ''";
                return Err(self.throw_buffer_node_error(
                    "TypeError",
                    "ERR_INVALID_ARG_VALUE",
                    message.to_string(),
                ));
            }
            Value::Str(specifier) => specifier,
            other => {
                return Err(InterpreterError::RequireSpecifierNotString {
                    got: self.node_received_description_in(module, &other),
                });
            }
        };
        let module = module.ok_or_else(|| InterpreterError::InternalError {
            details: "module:require apply hostcall missing module context".to_string(),
        })?;
        match self.require_module_from(module, &specifier, loaded_from) {
            // Ordinary misses name the request. Package maps can instead
            // supply a selected file and the path of its owning map.
            Err(InterpreterError::ModuleResolutionFailed { reason, .. }) => {
                self.require_failure(module, args.start, specifier.as_ref(), &reason)
            }
            result => result,
        }
    }

    /// Only CommonJS lookup misses have a require stack. Raw IR host calls
    /// without a wrapper retain their resolver diagnostic. Import failures
    /// and package policy errors have different codes and messages.
    fn require_failure(
        &mut self,
        module: &Ir3Module,
        request_register: u32,
        specifier: &str,
        reason: &ModuleResolutionFailureReason,
    ) -> Result<Value, InterpreterError> {
        let issuer = self
            .current_module_specifier
            .as_deref()
            .and_then(|id| self.module_state.modules.get(id))
            .and_then(|record| record.cjs_module_object);
        let (issuer, target, path) = match (issuer, reason) {
            (
                Some(id),
                ModuleResolutionFailureReason::ModuleNotFound
                | ModuleResolutionFailureReason::BareSpecifiersNotSupported,
            ) if !specifier.starts_with("node:") => (Some(id), specifier, None),
            // A selected target fails before Node walks the require stack.
            // In particular, do not invoke a caller's filename getter.
            (Some(_), ModuleResolutionFailureReason::PackageTargetNotFound { target, path }) => {
                (None, target.as_str(), path.as_deref())
            }
            _ => {
                return Err(self.throw_module_resolution_failure(
                    specifier,
                    reason,
                    ImportStyle::Require,
                ));
            }
        };
        let observation = self.begin_property_observation([request_register])?;
        // A filename getter can detach an ancestor while its earlier
        // filenames are still held by the native stack builder.
        self.gc_nested_request = None;
        let mut scratch = 0;
        let mut message = StringOutputBuffer::default();
        let result = (|| {
            let mut names = Vec::new();
            let mut seen = BTreeSet::new();
            let mut owner = issuer.map_or(Value::Undefined, Value::Object);
            while owner.is_truthy() {
                self.json_charge_work()?;
                if let Value::Object(id) = &owner {
                    StringOutputBuffer::reserve(
                        self,
                        &mut scratch,
                        MEMORY_ESTIMATE_MAP_ENTRY_BYTES,
                    )?;
                    if !seen.insert(*id) {
                        break;
                    }
                }
                let count = names.len() + 1;
                StringOutputBuffer::grow_vec(
                    self,
                    &mut names,
                    count,
                    u32::MAX as usize,
                    &mut scratch,
                )?;
                let filename = self.require_resolve_get(module, &owner, "filename".into())?;
                let name = if filename.is_truthy() {
                    filename
                } else {
                    self.require_resolve_get(module, &owner, "id".into())?
                };
                StringOutputBuffer::reserve(self, &mut scratch, Self::estimate_value_bytes(&name))?;
                names.push(name);
                // A public getter or a lookalike's .parent cannot redirect
                // this walk. Only the module's private parent slot can.
                owner = self.cjs_parent(&owner)?;
                self.observe_scoped_callback_result()?;
            }

            // Node gathers the values before joining them. A custom toString
            // can run guest code, so keep its order and the original values.
            message.push_text(self, "Cannot find module '")?;
            message.push_text(self, target)?;
            message.push_text(
                self,
                if issuer.is_some() {
                    "'\nRequire stack:"
                } else {
                    "'"
                },
            )?;
            for name in &names {
                message.push_text(self, "\n- ")?;
                if !name.is_nullish() {
                    let text = self.generic_to_js_string(Some(module), name.clone())?;
                    self.observe_scoped_callback_result()?;
                    message.push(self, &text)?;
                }
            }
            let text = message.finish(self)?;
            let label = self.json_parse_context_label()?;
            let stack = issuer
                .map(|_| self.alloc_protocol_array_with_label(&names, &label))
                .transpose()?;
            let prototype = self.ensure_builtin_prototype("Error")?;
            let error = self.alloc_object_with_prototype(Some(prototype))?;
            self.initialize_error_object_with_label(
                error,
                NativeErrorKind::Error,
                Some(text),
                &label,
                None,
            )?;
            self.set_object_property(error, "code".into(), Value::str("MODULE_NOT_FOUND"))?;
            if let Some(stack) = stack {
                self.json_store_parsed_property(
                    error,
                    "requireStack".into(),
                    Value::Object(stack),
                )?;
            } else if let Some(path) = path {
                StringOutputBuffer::reserve(self, &mut scratch, Self::estimate_string_bytes(path))?;
                self.json_store_parsed_property(error, "path".into(), Value::str(path))?;
            }
            Err(self.throw_guest_value(Value::Object(error), label)?)
        })();
        message.release(self);
        self.json_release_temporary(scratch);
        self.finish_property_read_observation(observation, result)
    }

    /// Preserve the catchable Node code of an admitted resolution outcome.
    /// Package encapsulation and private imports errors must remain distinct
    /// from absence so npm feature-detection can select the right fallback.
    pub(super) fn throw_module_resolution_failure(
        &mut self,
        specifier: &str,
        reason: &ModuleResolutionFailureReason,
        style: ImportStyle,
    ) -> InterpreterError {
        if specifier.starts_with("node:")
            && matches!(
                reason,
                ModuleResolutionFailureReason::ModuleNotFound
                    | ModuleResolutionFailureReason::BareSpecifiersNotSupported
            )
        {
            return self.throw_module_error_with_code(
                "Error",
                format!("No such built-in module: {specifier}"),
                "ERR_UNKNOWN_BUILTIN_MODULE",
            );
        }
        let (name, message) = match reason {
            ModuleResolutionFailureReason::PackagePathNotExported => (
                "Error",
                format!("Package subpath '{specifier}' is not exported"),
            ),
            ModuleResolutionFailureReason::PackageImportNotDefined => (
                "TypeError",
                format!("Package import specifier '{specifier}' is not defined"),
            ),
            ModuleResolutionFailureReason::InvalidPackageTarget(_)
            | ModuleResolutionFailureReason::InvalidPackageConfig(_) => {
                ("Error", format!("Cannot resolve '{specifier}': {reason}"))
            }
            ModuleResolutionFailureReason::InvalidPackageSpecifier(_) => (
                "TypeError",
                format!("Cannot resolve '{specifier}': {reason}"),
            ),
            ModuleResolutionFailureReason::NativeAddonUnsupported => (
                "Error",
                format!("Native addon '{specifier}' cannot be loaded: {reason}"),
            ),
            _ => (
                "Error",
                format!("Cannot find module '{specifier}'\n{reason}"),
            ),
        };
        self.throw_module_error_with_code(name, message, reason.guest_error_code(style))
    }

    pub(super) fn throw_module_error_with_code(
        &mut self,
        name: &'static str,
        message: String,
        code: &'static str,
    ) -> InterpreterError {
        let error = self.throw_js_error(name, message);
        if let Some(Value::Object(error_id)) = self.pending_exception.clone()
            && let Err(failure) = self.show_error_code(error_id, code)
        {
            return failure;
        }
        error
    }

    /// Dispatch an ESM import and emit exactly one module-load telemetry record
    /// for both success and failure.
    ///
    /// `ImportModule` is an IR read effect rather than a HostCall, so its caller
    /// applies the shared live gate explicitly before reaching this telemetry
    /// and resolver boundary.
    pub(super) fn dispatch_import_hostcall(
        &mut self,
        capability: &str,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        self.dispatch_import_hostcall_from(
            capability,
            args,
            module,
            &ImportAttributes::default(),
            &mut LoadedFrom::Host,
        )
    }

    pub(super) fn dispatch_import_hostcall_from(
        &mut self,
        capability: &str,
        args: RegRange,
        module: Option<&Ir3Module>,
        import_attributes: &ImportAttributes,
        loaded_from: &mut LoadedFrom,
    ) -> Result<Value, InterpreterError> {
        *loaded_from = LoadedFrom::Host;
        // Telemetry's arguments_hash identifies register operands, as for other
        // instructions. Static attributes are authenticated by the enclosing
        // IR hash and checked on every request; this hash is not a route grant.
        let args_hash = self.hostcall_arguments_hash(args);
        let outcome = if capability == crate::capability::DYNAMIC_IMPORT_CAPABILITY {
            self.dynamic_import(args, module)
        } else {
            self.dispatch_import_hostcall_inner(args, module, import_attributes, loaded_from)
        };
        // See `dispatch_require_hostcall`: nested module evaluation records
        // inner completions first, so the outer record takes its timestamp at
        // completion as well.
        let timestamp_ns = self.instructions_executed;
        self.record_hostcall_telemetry(capability, args, timestamp_ns, args_hash, &outcome);
        outcome
    }

    pub(super) fn dispatch_import_hostcall_inner(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
        import_attributes: &ImportAttributes,
        loaded_from: &mut LoadedFrom,
    ) -> Result<Value, InterpreterError> {
        let specifier_value = if args.count > 0 {
            self.read_reg(args.start)?
        } else {
            Value::Undefined
        };
        let specifier = match specifier_value {
            Value::Str(specifier) => specifier,
            other => {
                return Err(InterpreterError::ImportSpecifierNotString {
                    got: other.type_name().to_string(),
                });
            }
        };
        let module = module.ok_or_else(|| InterpreterError::InternalError {
            details: "module import hostcall missing module context".to_string(),
        })?;
        self.import_module_from(module, &specifier, import_attributes, loaded_from)
    }

    /// Read ImportCall's options using ordinary Get and own-property
    /// operations. Enumerate every value before checking its type: an earlier
    /// non-string value must not skip a later getter or replace its throw.
    fn dynamic_import_attributes(
        &mut self,
        module: &Ir3Module,
        options: Value,
    ) -> Result<ImportAttributes, InterpreterError> {
        if matches!(options, Value::Undefined) {
            return Ok(ImportAttributes::default());
        }
        if !options.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined for import() options".to_string(),
                got: options.type_name().to_string(),
            });
        }
        // Getter results and enumeration keys live in native locals until
        // extraction completes, as in the canonical Object.entries path.
        self.gc_nested_request = None;
        let attributes = self.get_v(module, &options, &RuntimePropertyKey::from("with"))?;
        self.observe_scoped_callback_result()?;
        if matches!(attributes, Value::Undefined) {
            return Ok(ImportAttributes::default());
        }
        if !attributes.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "object or undefined for import() options.with".to_string(),
                got: attributes.type_name().to_string(),
            });
        }
        let Some(holder) = self.own_property_holder(Some(module), &attributes, true)? else {
            return Ok(ImportAttributes::default());
        };
        if let Some(shape) = self.object_mutation_labels.get(&holder) {
            self.check_temporary_memory_budget(Self::estimate_label_bytes(shape))?;
            let shape = shape.clone();
            self.json_observe_label(shape)?;
        }
        let keys = self.proxy_aware_own_property_keys(Some(module), holder, 0)?;
        let mut scratch = Self::estimate_value_vec_bytes(&keys);
        self.json_reserve_temporary(scratch)?;
        let outcome = (|| {
            let mut entries = Vec::new();
            for key in keys {
                self.json_charge_work()?;
                let Value::Str(key) = key else {
                    continue;
                };
                let property = RuntimePropertyKey::String(key.clone());
                self.reflect_observe_selected_property(holder, &property)?;
                let string_index = self.active_proxy_record(holder, "get")?.is_none()
                    && key.as_str().is_some_and(|name| {
                        name != "length" && self.string_wrapper_own_property(holder, name).is_some()
                    });
                if !string_index
                    && !self.own_string_key_is_enumerable(Some(module), holder, &key, 0)?
                {
                    continue;
                }
                if entries.len() == crate::import_attributes::MAX_IMPORT_ATTRIBUTES {
                    return Err(InterpreterError::ModuleLoweringFailed {
                        specifier: "<dynamic import>".to_string(),
                        error: "dynamic import attribute count exceeds the configured limit"
                            .to_string(),
                    });
                }
                let value = self.get_v(module, &attributes, &property)?;
                self.observe_scoped_callback_result()?;
                let bytes = (std::mem::size_of::<(JsString, Value)>() as u64)
                    .saturating_add(Self::estimate_value_bytes(&Value::Str(key.clone())))
                    .saturating_add(Self::estimate_value_bytes(&value));
                self.json_reserve_temporary(bytes)?;
                scratch = scratch.saturating_add(bytes);
                entries.push((key, value));
            }
            let mut values = BTreeMap::new();
            for (key, value) in entries {
                let Value::Str(value) = value else {
                    return Err(InterpreterError::TypeError {
                        expected: "string import attribute value".to_string(),
                        got: value.type_name().to_string(),
                    });
                };
                let (Some(key), Some(value)) = (key.as_str(), value.as_str()) else {
                    return Err(Self::dynamic_import_attribute_error(
                        "ERR_IMPORT_ATTRIBUTE_UNSUPPORTED: import attributes require supported Unicode strings"
                            .to_string(),
                    ));
                };
                if key.len() > crate::import_attributes::MAX_IMPORT_ATTRIBUTE_KEY_BYTES
                    || value.len() > crate::import_attributes::MAX_IMPORT_ATTRIBUTE_VALUE_BYTES
                {
                    return Err(InterpreterError::ModuleLoweringFailed {
                        specifier: "<dynamic import>".to_string(),
                        error: "dynamic import attribute string exceeds the configured limit"
                            .to_string(),
                    });
                }
                let bytes = MEMORY_ESTIMATE_MAP_ENTRY_BYTES
                    .saturating_add(Self::estimate_string_bytes(key))
                    .saturating_add(Self::estimate_string_bytes(value));
                self.json_reserve_temporary(bytes)?;
                scratch = scratch.saturating_add(bytes);
                values.insert(key.to_string(), value.to_string());
            }
            let attributes = ImportAttributes::new(values).map_err(|error| {
                InterpreterError::ModuleLoweringFailed {
                    specifier: "<dynamic import>".to_string(),
                    error: error.to_string(),
                }
            })?;
            if let Some((key, _)) = attributes.iter().find(|(key, _)| key.as_str() != "type") {
                return Err(Self::dynamic_import_attribute_error(format!(
                    "ERR_IMPORT_ATTRIBUTE_UNSUPPORTED: import attribute '{key}' is not supported"
                )));
            }
            Ok(attributes)
        })();
        self.json_release_temporary(scratch);
        outcome
    }

    fn dynamic_import_selection(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
    ) -> Result<(String, ImportAttributes), InterpreterError> {
        let end =
            args.start
                .checked_add(args.count)
                .ok_or(InterpreterError::RegisterOutOfBounds {
                    register: args.start,
                    max: self.config.max_registers,
                })?;
        let observation = self.begin_property_observation(args.start..end)?;
        let mut specifier_bytes = 0;
        let outcome = (|| {
            let specifier = self.builtin_search_js_string(module, args, 0)?;
            let specifier = Self::utf8_module_specifier(&specifier)?;
            let bytes = Self::estimate_string_bytes(specifier);
            self.json_reserve_temporary(bytes)?;
            specifier_bytes = bytes;
            let specifier = specifier.to_string();
            let options = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
            let attributes = self.dynamic_import_attributes(module, options)?;
            Ok((specifier, attributes))
        })();
        self.json_release_temporary(specifier_bytes);
        self.finish_property_read_observation(observation, outcome)
    }

    /// `import(specifier)` (ES2020 12.3.10.1 with HostImportModuleDynamically
    /// and FinishDynamicImport, 15.2.1.17-18): a new promise fulfilled with
    /// the module's namespace object, or rejected with what ToString of the
    /// specifier, resolution or evaluation threw. A guest-catchable failure
    /// never throws at the call site; engine faults, resource limits and
    /// lowering refusals end the run, as they do for a static import.
    ///
    /// ToString is observable on the calling stack. Resolution, policy and
    /// evaluation run as a host job after the current checkpoint, using the
    /// initiating module's captured context and the ordinary loader/cache.
    pub(super) fn dynamic_import(
        &mut self,
        args: RegRange,
        module: Option<&Ir3Module>,
    ) -> Result<Value, InterpreterError> {
        let module = module.ok_or_else(|| InterpreterError::InternalError {
            details: "module:dynamic_import hostcall missing module context".to_string(),
        })?;
        let mut specifier_label = self.join_arg_range_label(args)?;
        let selection = self.dynamic_import_selection(module, args);
        if let Some(label) = self.pending_hostcall_result_label.as_ref() {
            specifier_label =
                self.join_owned_label_with_temporary_budget(specifier_label, label)?;
        }
        // Intrinsic Promise allocation is unobservable. Do it after the
        // arbitrary ToString/options callbacks, so no unrooted Promise spans them.
        let promise = self.create_promise()?;
        let (specifier, import_attributes) = match selection {
            Ok(selection) => selection,
            Err(error) => {
                let result = self
                    .dynamic_import_rejection(error, &specifier_label)
                    .and_then(|(reason, label)| self.reject_promise(promise, reason, label));
                if let Err(error) = result {
                    self.rollback_fresh_promise(promise);
                    return Err(error);
                }
                return Ok(Value::Promise(promise.0));
            }
        };
        let referrer = self
            .current_module_specifier
            .as_deref()
            .unwrap_or(&module.header.source_label);
        let owner_module = self
            .module_state
            .modules
            .get(referrer)
            .and_then(|record| record.compiled_module.as_ref())
            .filter(|program| program.header.source_label == module.header.source_label)
            .cloned();
        let Some(owner_module) = owner_module else {
            let error = InterpreterError::ModuleEvaluationFailed {
                specifier: referrer.to_string(),
                reason: "dynamic import's initiating module program is not retained".to_string(),
            };
            self.rollback_fresh_promise(promise);
            return Err(error);
        };
        let capture_bytes = Self::estimate_string_bytes(referrer)
            .saturating_add(
                self.active_cjs_context
                    .as_ref()
                    .map(|context| Self::estimate_string_bytes(&context.module_specifier))
                    .unwrap_or(0),
            )
            .saturating_add(
                self.active_execution_context_label()
                    .map(Self::estimate_label_bytes)
                    .unwrap_or(0),
            );
        if let Err(error) = self.check_temporary_memory_budget(capture_bytes) {
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        let task = PendingDynamicImportTask {
            owner_module,
            referrer: referrer.to_string(),
            specifier,
            import_attributes,
            promise,
            label: specifier_label,
            cjs_context: self.active_cjs_context.clone(),
            inline_context_label: self.active_execution_context_label().cloned(),
            source_ip: self.ip,
        };
        let retained_bytes = Self::pending_dynamic_import_task_bytes(&task);
        if let Err(error) = self.apply_memory_component_delta(0, retained_bytes) {
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        let previous_promise_bytes = self.promise_runtime_memory_bytes();
        let sequence = self.event_loop.schedule_io_completion(
            crate::closure_model::ClosureHandle(u32::MAX),
            task.label.clone(),
        );
        if let Err(error) = self.apply_promise_runtime_memory_delta(previous_promise_bytes) {
            self.event_loop.rollback_last_scheduled(sequence);
            self.estimated_memory_bytes =
                self.estimated_memory_bytes.saturating_sub(retained_bytes);
            self.rollback_fresh_promise(promise);
            return Err(error);
        }
        self.pending_dynamic_imports
            .insert(sequence, Arc::new(task));
        Ok(Value::Promise(promise.0))
    }
}

#[cfg(test)]
mod require_search_expansion_budget_tests {
    use super::*;

    fn core() -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.max_total_memory_bytes = 8 * 1024 * 1024;
        config.module_root = Some("/sandbox".to_string());
        let mut core = InterpreterCore::new(config, "require-search-budget");
        core.current_module_specifier = Some("/sandbox/entry.cjs".to_string());
        core
    }

    #[test]
    fn require_stack_bounds_cycles_releases_scratch_and_preserves_labels() {
        use crate::ir_contract::Ir0Module;
        use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
        use crate::parser_api_stability::parse_script;

        let mut core = core();
        core.config
            .granted_capabilities
            .insert(RuntimeCapability::HeapAllocate);
        let entry = "/sandbox/entry.cjs";
        let module = lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(parse_script("0;").unwrap(), entry),
            &LoweringContext::new("require-stack", "missing", "native"),
        )
        .unwrap()
        .ir3;
        core.ensure_module_record(&module, entry).unwrap();
        let wrapper = core
            .alloc_cjs_module_object(&module, entry, None, Value::Undefined)
            .unwrap();
        core.module_state
            .modules
            .get_mut(entry)
            .unwrap()
            .cjs_module_object = Some(wrapper);
        core.write_reg_with_label(1, Value::Object(wrapper), Label::Secret)
            .unwrap();
        core.set_cjs_parent(
            Some(Value::Object(wrapper)),
            RegRange { start: 1, count: 1 },
        )
        .unwrap();
        core.clear_pending_hostcall_result_label();
        core.write_reg(0, Value::str("./absent")).unwrap();
        let fail = |core: &mut InterpreterCore| {
            core.require_failure(
                &module,
                0,
                "./absent",
                &ModuleResolutionFailureReason::ModuleNotFound,
            )
            .expect_err("missing dependency")
        };
        core.json_reserve_temporary(13).unwrap();
        let limit = core.config.max_total_memory_bytes;
        core.config.max_total_memory_bytes = core.estimated_memory_bytes() + 16;
        assert!(matches!(
            fail(&mut core),
            InterpreterError::MemoryBudgetExceeded { .. }
        ));
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 13);
        core.config.max_total_memory_bytes = limit;
        let work = core.config.instruction_budget;
        core.config.instruction_budget = 0;
        assert!(matches!(
            fail(&mut core),
            InterpreterError::BudgetExhausted { .. }
        ));
        assert!(core.pending_exception.is_none());
        assert_eq!(core.json_parse_temporary_bytes, 13);
        core.config.instruction_budget = work;
        assert!(matches!(
            fail(&mut core),
            InterpreterError::UncaughtException { .. }
        ));
        assert_eq!(core.json_parse_temporary_bytes, 13);
        core.json_release_temporary(13);
        let Some(Value::Object(error)) = core.pending_exception else {
            panic!("expected a catchable Error");
        };
        assert_eq!(core.pending_exception_label, Label::Secret);
        let Some(Value::Object(stack)) = core.heap[error.0 as usize]
            .properties
            .get("requireStack")
            .cloned()
        else {
            panic!("expected the requireStack array");
        };
        assert_eq!(core.read_array_like_values(stack), [Value::str(entry)]);
        for (object, key) in [(error, "message"), (error, "requireStack"), (stack, "0")] {
            assert_eq!(
                core.own_stored_runtime_property_label(object, &key.into()),
                Label::Secret
            );
        }
        assert_eq!(
            core.estimated_memory_bytes(),
            core.recompute_estimated_memory_bytes()
        );
    }

    #[test]
    fn search_expansion_admission_covers_all_roots_and_keeps_a_live_peak_reservation() {
        let mut core = core();
        let before = core.json_parse_temporary_bytes;
        let first = core
            .reserve_require_search_expansion("pick", Some(&["first".to_string()]))
            .unwrap();
        assert!(first > 0);
        assert_eq!(core.json_parse_temporary_bytes, before + first);
        core.json_release_temporary(first);
        let both = core
            .reserve_require_search_expansion(
                "pick",
                Some(&["first".to_string(), "second".to_string()]),
            )
            .unwrap();
        assert!(both > first);
        core.json_release_temporary(both);
        assert_eq!(core.json_parse_temporary_bytes, before);
    }

    #[test]
    fn deep_expansion_refusal_and_work_exhaustion_release_native_scratch() {
        let mut core = core();
        let before = core.json_parse_temporary_bytes;
        let deep = format!("/sandbox/{}", "segment/".repeat(1500));
        let error = core
            .reserve_require_search_expansion("pick", Some(&[deep]))
            .unwrap_err();
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded { .. }
        ));
        assert_eq!(core.json_parse_temporary_bytes, before);
        core.config.instruction_budget = 0;
        let error = core
            .reserve_require_search_expansion("pick", Some(&["first".to_string()]))
            .unwrap_err();
        assert!(matches!(error, InterpreterError::BudgetExhausted { .. }));
        assert_eq!(core.json_parse_temporary_bytes, before);
        core.config.instruction_budget = 100_000;
        let reserved = core
            .reserve_require_search_expansion("pick", Some(&["first".to_string()]))
            .unwrap();
        core.json_release_temporary(reserved);
        assert_eq!(core.json_parse_temporary_bytes, before);
    }

    #[test]
    fn relative_search_roots_and_request_ancestors_consume_work_budget() {
        let deep = "segment/".repeat(200);
        for (specifier, root) in [
            ("./pick".to_string(), format!("/sandbox/{deep}")),
            (format!("./{deep}pick"), "/sandbox".to_string()),
        ] {
            let mut core = core();
            core.config.instruction_budget = 1_000;
            let before = core.json_parse_temporary_bytes;
            let shallow = core
                .reserve_require_search_expansion("./pick", Some(&["/sandbox".to_string()]))
                .unwrap();
            core.json_release_temporary(shallow);
            let error = core
                .reserve_require_search_expansion(&specifier, Some(&[root]))
                .unwrap_err();
            assert!(matches!(error, InterpreterError::BudgetExhausted { .. }));
            assert_eq!(core.json_parse_temporary_bytes, before);
        }
    }

    #[test]
    fn captured_lookup_directory_expansion_is_admitted_before_enumeration() {
        let mut core = core();
        core.current_module_specifier =
            Some(format!("/sandbox/{}entry.cjs", "segment/".repeat(1500)));
        let before = core.json_parse_temporary_bytes;
        let error = core
            .reserve_require_search_expansion("pick", None)
            .unwrap_err();
        assert!(matches!(
            error,
            InterpreterError::MemoryBudgetExceeded { .. }
        ));
        assert_eq!(core.json_parse_temporary_bytes, before);
        // A builtin has no directory expansion; its metadata policy still
        // runs in the caller, independently of this scratch reservation.
        assert_eq!(
            core.reserve_require_search_expansion("node:fs", None)
                .unwrap(),
            0
        );
    }
}

#[cfg(test)]
mod array_iterator_receiver_tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::ir_contract::Ir0Module;
    use crate::lowering_pipeline::{LoweringContext, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    fn lower(source: &str) -> Ir3Module {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "array-iterator-labels.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("iterator label source parses");
        lower_ir0_to_ir3(
            &Ir0Module::from_syntax_tree(tree, "array-iterator-labels.js"),
            &LoweringContext::new(
                "array-iterator-trace",
                "array-iterator-decision",
                "array-iterator-policy",
            ),
        )
        .expect("iterator label source lowers")
        .ir3
    }

    fn cores() -> impl Iterator<Item = InterpreterCore> {
        [
            InterpreterConfig::quickjs_defaults(),
            InterpreterConfig::v8_defaults(),
        ]
        .into_iter()
        .map(|mut config| {
            config.granted_capabilities = [
                RuntimeCapability::VmDispatch,
                RuntimeCapability::HeapAllocate,
                RuntimeCapability::Builtin,
            ]
            .into_iter()
            .collect();
            InterpreterCore::new(config, "array-iterator-labels")
        })
    }

    #[test]
    fn callable_and_exotic_array_like_property_reads_preserve_labels() {
        for source in [
            "function source(a) {} source[0] = 7; source",
            "const source = Promise.resolve(null); source.length = 1; source[0] = 7; source",
        ] {
            let module = lower(source);
            for key in ["length", "0"] {
                for mut core in cores() {
                    let receiver = core.execute(&module).expect("source initializes").value;
                    let backing = core
                        .own_property_holder(Some(&module), &receiver, false)
                        .expect("source property holder")
                        .expect("source has backing properties");
                    core.set_own_property_label(backing, key, &Label::Secret)
                        .expect("property label fits");
                    let iterator = core
                        .array_prototype_iterator_for_receiver(receiver, "values")
                        .expect("iterator creation");
                    core.clear_pending_hostcall_result_label();
                    assert_eq!(
                        core.advance_for_of_iterator(Some(&module), iterator)
                            .expect("iterator step"),
                        Some(Value::Int(7)),
                        "source: {source}, classified property: {key}"
                    );
                    assert_eq!(
                        core.take_pending_hostcall_result_label(),
                        Some(Label::Secret),
                        "source: {source}, classified property: {key}"
                    );
                    assert_eq!(
                        core.estimated_memory_bytes(),
                        core.recompute_estimated_memory_bytes()
                    );
                }
            }
        }
    }

    #[test]
    fn array_like_length_conversion_preserves_callback_result_labels() {
        let module = lower(
            r#"({
                length: { n: 1, valueOf: function () { return this.n; } },
                0: 7
            })"#,
        );
        for mut core in cores() {
            let receiver = core.execute(&module).expect("source initializes").value;
            let length = core
                .iterator_protocol_value_property(
                    Some(&module),
                    receiver.clone(),
                    &RuntimePropertyKey::String(JsString::from("length")),
                )
                .expect("length object");
            let Value::Object(length) = length else {
                panic!("length fixture must be an object");
            };
            core.set_own_property_label(length, "n", &Label::Secret)
                .expect("conversion input label fits");
            let iterator = core
                .array_prototype_iterator_for_receiver(receiver, "values")
                .expect("iterator creation");
            core.clear_pending_hostcall_result_label();
            assert_eq!(
                core.advance_for_of_iterator(Some(&module), iterator)
                    .expect("iterator step"),
                Some(Value::Int(7))
            );
            assert_eq!(
                core.take_pending_hostcall_result_label(),
                Some(Label::Secret),
                "length conversion's returned secret must taint the iterator step"
            );
            assert_eq!(
                core.estimated_memory_bytes(),
                core.recompute_estimated_memory_bytes()
            );
        }
    }

    #[test]
    fn callable_conversion_preserves_getter_result_and_skipped_method_labels() {
        for (source, classified_key) in [
            (
                "function n() {} n.count = 1; n[Symbol.toPrimitive] = function () { return this.count; }; n",
                "count",
            ),
            (
                "function n() {} n.hook = function () { return 1; }; Object.defineProperty(n, 'valueOf', { get: function () { return this.hook; } }); n",
                "hook",
            ),
            (
                "function n() {} n.valueOf = 7; n.toString = function () { return 1; }; n",
                "valueOf",
            ),
        ] {
            let module = lower(source);
            for mut core in cores() {
                let receiver = core.execute(&module).expect("source initializes").value;
                let backing = core
                    .own_property_holder(Some(&module), &receiver, false)
                    .expect("callable property holder")
                    .expect("callable owns conversion properties");
                core.set_own_property_label(backing, classified_key, &Label::Secret)
                    .expect("conversion property label fits");
                core.clear_pending_hostcall_result_label();
                assert_eq!(
                    core.coerce_runtime_primitive(Some(&module), receiver, false)
                        .expect("callable conversion"),
                    Value::Int(1),
                    "{source}"
                );
                assert_eq!(
                    core.take_pending_hostcall_result_label(),
                    Some(Label::Secret),
                    "{source}"
                );
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }

    #[test]
    fn callable_conversion_without_module_keeps_native_text_fallback() {
        let module = lower(
            "function n() {} n[Symbol.toPrimitive] = function () { throw 'must not run'; }; n",
        );
        for mut core in cores() {
            let receiver = core.execute(&module).expect("source initializes").value;
            for hint in ["number", "string", "default"] {
                core.clear_pending_hostcall_result_label();
                let result = core
                    .coerce_runtime_primitive_with_hint(None, receiver.clone(), hint)
                    .expect("module-free conversion retains its fallback");
                assert!(matches!(result, Value::Str(_)), "{result:?}");
                assert_eq!(core.take_pending_hostcall_result_label(), None);
                assert_eq!(
                    core.estimated_memory_bytes(),
                    core.recompute_estimated_memory_bytes()
                );
            }
        }
    }
}
