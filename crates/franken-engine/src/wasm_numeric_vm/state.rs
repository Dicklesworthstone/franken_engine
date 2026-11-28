//! Bounded WebAssembly instance state and start-function execution.
//!
//! The compiled module is immutable. Instantiation validates every active data
//! segment before allocating or publishing state; calls on one instance share
//! writes, while independent instances never share memory or globals. Failed
//! stores and growth do not partially mutate memory. Earlier completed guest
//! writes are deliberately retained when a later instruction traps.

use super::*;
use std::sync::Arc;

#[path = "state/extended.rs"]
mod extended;

#[path = "state/host.rs"]
mod host;
pub use host::{WasmHostCaller, WasmHostError, WasmHostImports};

#[cfg(test)]
#[path = "state/data_tests.rs"]
mod data_tests;

#[path = "tables.rs"]
mod tables;

const PAGE_BYTES: u64 = 65_536;
const MEMORY32_MAX_PAGES: u32 = 65_536;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmStateError {
    Host(WasmHostError),
    LimitExceeded {
        resource: String,
        actual: u64,
        max: u64,
    },
    AllocationFailed {
        bytes: u64,
    },
    MemoryOutOfBounds {
        address: u64,
        width: u64,
        memory_bytes: u64,
    },
    DataSegmentOutOfBounds {
        segment: usize,
        offset: u32,
        length: usize,
        memory_bytes: u64,
    },
    UnknownDataSegment {
        data_index: u32,
    },
    DataSourceOutOfBounds {
        data_index: u32,
        offset: u32,
        length: u32,
        data_bytes: u64,
    },
    UnknownGlobal {
        global_index: u32,
    },
    ImmutableGlobal {
        global_index: u32,
    },
    UnknownTable {
        table_index: u32,
    },
    TableElementOutOfBounds {
        table_index: u32,
        element_index: u32,
        table_size: u32,
    },
    UninitializedTableElement {
        table_index: u32,
        element_index: u32,
    },
    ElementSegmentOutOfBounds {
        segment: usize,
        table_index: u32,
        offset: u32,
        length: usize,
        table_size: u32,
    },
    ElementSourceOutOfBounds {
        element: u32,
        offset: u32,
        length: u32,
        element_count: u64,
    },
    IndirectCallTypeMismatch {
        function_index: u32,
        type_index: u32,
    },
}

impl fmt::Display for WasmStateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(error) => write!(f, "{error}"),
            Self::LimitExceeded {
                resource,
                actual,
                max,
            } => write!(f, "wasm {resource} {actual} exceeds limit {max}"),
            Self::AllocationFailed { bytes } => {
                write!(f, "cannot allocate {bytes} bytes of wasm instance state")
            }
            Self::MemoryOutOfBounds {
                address,
                width,
                memory_bytes,
            } => write!(
                f,
                "wasm memory access [{address}, +{width}) exceeds {memory_bytes} bytes"
            ),
            Self::DataSegmentOutOfBounds {
                segment,
                offset,
                length,
                memory_bytes,
            } => write!(
                f,
                "wasm data segment {segment} at {offset} with {length} bytes exceeds {memory_bytes}-byte memory"
            ),
            Self::UnknownDataSegment { data_index } => {
                write!(f, "unknown wasm data segment {data_index}")
            }
            Self::DataSourceOutOfBounds {
                data_index,
                offset,
                length,
                data_bytes,
            } => write!(
                f,
                "wasm data segment {data_index} access [{offset}, +{length}) exceeds {data_bytes} bytes"
            ),
            Self::UnknownGlobal { global_index } => write!(f, "unknown wasm global {global_index}"),
            Self::ImmutableGlobal { global_index } => {
                write!(f, "cannot assign immutable wasm global {global_index}")
            }
            Self::UnknownTable { table_index } => write!(f, "unknown wasm table {table_index}"),
            Self::TableElementOutOfBounds {
                table_index,
                element_index,
                table_size,
            } => write!(
                f,
                "wasm table {table_index} index {element_index} exceeds size {table_size}"
            ),
            Self::UninitializedTableElement {
                table_index,
                element_index,
            } => write!(f, "wasm table {table_index} index {element_index} is null"),
            Self::ElementSegmentOutOfBounds {
                segment,
                table_index,
                offset,
                length,
                table_size,
            } => write!(
                f,
                "wasm element segment {segment} at {offset} with {length} entries exceeds table {table_index} size {table_size}"
            ),
            Self::ElementSourceOutOfBounds {
                element,
                offset,
                length,
                element_count,
            } => write!(
                f,
                "wasm element segment {element} access [{offset}, +{length}) exceeds {element_count} entries"
            ),
            Self::IndirectCallTypeMismatch {
                function_index,
                type_index,
            } => write!(
                f,
                "wasm indirect function {function_index} does not match type {type_index}"
            ),
        }
    }
}

impl std::error::Error for WasmStateError {}

impl From<WasmStateError> for WasmNumericVmError {
    fn from(error: WasmStateError) -> Self {
        Self::State(error)
    }
}

fn invalid(detail: impl Into<String>) -> WasmNumericVmError {
    WasmNumericVmError::InvalidModule {
        detail: detail.into(),
    }
}

#[derive(Debug, Clone)]
struct MemoryType {
    minimum: u32,
    maximum: u32,
}

#[derive(Debug, Clone)]
struct DataSegment {
    // None denotes a passive segment. Its immutable payload can be shared,
    // but each instance owns its own live/dropped handle.
    offset: Option<u32>,
    bytes: Arc<[u8]>,
}

#[derive(Debug, Clone)]
struct Global {
    value: WasmBoundaryValue,
    mutable: bool,
}

#[derive(Debug, Clone, Default)]
pub(super) struct ModuleState {
    memory: Option<MemoryType>,
    data: Vec<DataSegment>,
    data_count: Option<u32>,
    globals: Vec<Global>,
    tables: tables::TablePlan,
    start: Option<u32>,
    exports: BTreeMap<String, (u8, u32)>,
}

pub(super) struct StackEffect {
    /// Types consumed in pop order (length first for bulk operations).
    pub(super) pop: [Option<WasmValueType>; 3],
    pub(super) push: Option<WasmValueType>,
}

impl ModuleState {
    pub(super) fn parse_section(
        &mut self,
        id: u8,
        reader: &mut ByteReader<'_>,
        limits: &WasmNumericLimits,
    ) -> Result<(), WasmNumericVmError> {
        let other = self.globals.len().saturating_add(self.data.len());
        match id {
            4 => self.tables.parse_tables(reader, limits, other),
            9 => self
                .tables
                .parse_elements(reader, limits, other, &self.globals),
            5 => self.parse_memory(reader),
            6 => self.parse_globals(reader, limits),
            8 => {
                self.start = Some(reader.read_u32_leb()?);
                Ok(())
            }
            11 => self.parse_data(reader, limits),
            12 => {
                let count = reader.read_u32_leb()?;
                self.check_entry_count(count as usize, limits)?;
                self.data_count = Some(count);
                Ok(())
            }
            _ => Err(WasmNumericVmError::UnsupportedSection { section_id: id }),
        }
    }

    fn parse_memory(&mut self, reader: &mut ByteReader<'_>) -> Result<(), WasmNumericVmError> {
        let count = reader.read_u32_leb()?;
        if count > 1 {
            return Err(invalid("only one unshared memory32 is supported"));
        }
        if count == 0 {
            return Ok(());
        }
        let flags = reader.read_u8()?;
        if flags > 1 {
            return Err(invalid(
                "shared, memory64 and extended memory limits are unsupported",
            ));
        }
        let minimum = reader.read_u32_leb()?;
        let maximum = if flags == 1 {
            reader.read_u32_leb()?
        } else {
            MEMORY32_MAX_PAGES
        };
        if minimum > maximum || maximum > MEMORY32_MAX_PAGES {
            return Err(invalid("invalid memory32 limits"));
        }
        self.memory = Some(MemoryType { minimum, maximum });
        Ok(())
    }

    fn parse_data(
        &mut self,
        reader: &mut ByteReader<'_>,
        limits: &WasmNumericLimits,
    ) -> Result<(), WasmNumericVmError> {
        let count = reader.read_u32_leb()? as usize;
        self.check_entry_count(count, limits)?;
        // Even an empty passive segment needs a mode and a payload length.
        // Reject impossible counts before a count-controlled allocation.
        if count > reader.remaining().len() / 2 {
            return Err(invalid("truncated data segment vector"));
        }
        self.data
            .try_reserve_exact(count)
            .map_err(|_| WasmStateError::AllocationFailed {
                bytes: (count as u64).saturating_mul(std::mem::size_of::<DataSegment>() as u64),
            })?;
        for _ in 0..count {
            let active = match reader.read_u32_leb()? {
                0 => true,
                1 => false,
                2 if reader.read_u32_leb()? == 0 => true,
                _ => {
                    return Err(invalid(
                        "invalid data segment mode or unsupported memory index",
                    ));
                }
            };
            let offset = if active {
                if self.memory.is_none() {
                    return Err(invalid("active data segment requires memory zero"));
                }
                Some(constant_offset(reader, limits, &self.globals)?)
            } else {
                None
            };
            let length = reader.read_u32_leb()? as usize;
            // Check the section boundary before allocating the payload. Each
            // instance only clones a handle, not all retained passive bytes.
            let bytes = Arc::from(reader.read_bytes(length)?);
            self.data.push(DataSegment { offset, bytes });
        }
        Ok(())
    }

    fn check_entry_count(
        &self,
        additional: usize,
        limits: &WasmNumericLimits,
    ) -> Result<(), WasmNumericVmError> {
        let actual = self
            .globals
            .len()
            .saturating_add(self.data.len())
            .saturating_add(self.tables.records())
            .saturating_add(additional);
        if actual > limits.max_state_entries {
            return Err(WasmStateError::LimitExceeded {
                resource: "instance state records".into(),
                actual: actual as u64,
                max: limits.max_state_entries as u64,
            }
            .into());
        }
        Ok(())
    }

    fn parse_globals(
        &mut self,
        reader: &mut ByteReader<'_>,
        limits: &WasmNumericLimits,
    ) -> Result<(), WasmNumericVmError> {
        let count = reader.read_u32_leb()? as usize;
        self.check_entry_count(count, limits)?;
        for index in 0..count {
            let ty = read_value_type(reader.read_u8()?)?;
            let mutable = match reader.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(invalid("global mutability must be zero or one")),
            };
            // Defined globals have no access to imported host state. Only the
            // numeric constant-expression subset is admitted, with exact bits.
            let value = numeric_constant(reader, limits, &self.globals)?;
            if value.value_type() != ty {
                return Err(invalid(format!(
                    "global {index} initializer expected {ty}, got {}",
                    value.value_type()
                )));
            }
            self.globals
                .try_reserve(1)
                .map_err(|_| WasmStateError::AllocationFailed {
                    bytes: (count as u64).saturating_mul(std::mem::size_of::<Global>() as u64),
                })?;
            self.globals.push(Global { value, mutable });
        }
        Ok(())
    }

    pub(super) fn export_kind(&self, name: &str) -> Option<u8> {
        self.exports.get(name).map(|(kind, _)| *kind)
    }

    pub(super) fn table_export_index(&self, name: &str) -> Option<u32> {
        match self.exports.get(name) {
            Some(&(1, index)) => Some(index),
            _ => None,
        }
    }

    pub(super) fn global_export_index(&self, name: &str) -> Option<u32> {
        match self.exports.get(name) {
            Some(&(3, index)) => Some(index),
            _ => None,
        }
    }

    pub(super) fn non_function_exports(&self) -> impl Iterator<Item = (&str, u8, u32)> {
        self.exports
            .iter()
            .map(|(name, &(kind, index))| (name.as_str(), kind, index))
    }

    pub(super) fn global_meta(&self, index: u32) -> Option<(WasmValueType, bool)> {
        self.globals
            .get(index as usize)
            .map(|global| (global.value.value_type(), global.mutable))
    }

    pub(super) fn parse_export(
        &mut self,
        name: String,
        kind: u8,
        index: u32,
    ) -> Result<(), WasmNumericVmError> {
        match kind {
            1 => self.validate_table(index)?,
            2 if index == 0 && self.memory.is_some() => {}
            2 => return Err(invalid("memory export references missing memory")),
            3 => {
                self.global(index)?;
            }
            _ => return Err(WasmNumericVmError::ExportIsNotFunction { name, kind }),
        }
        self.exports.insert(name, (kind, index));
        Ok(())
    }

    pub(super) fn validate_module(&self, vm: &WasmNumericVm) -> Result<(), WasmNumericVmError> {
        if let Some(declared) = self.data_count
            && declared as usize != self.data.len()
        {
            return Err(invalid(format!(
                "data count section declares {declared} segments, data section provides {}",
                self.data.len()
            )));
        }
        self.tables.validate_functions(vm)?;
        if let Some(start) = self.start {
            let signature = vm.function_signature(start)?;
            if !signature.params.is_empty() || !signature.results.is_empty() {
                return Err(invalid(format!(
                    "start function {start} must have type [] -> []"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn validate_table(&self, index: u32) -> Result<(), WasmNumericVmError> {
        self.tables.validate_table(index)
    }

    fn validate_data(&self, data_index: u32) -> Result<(), WasmNumericVmError> {
        // Even an instruction in unreachable code requires a data-count section
        // and a real module-local segment. Active segments remain addressable;
        // their instance payloads are already dropped before start execution.
        if self.data_count.is_none() {
            return Err(invalid(
                "data-index instruction requires a data count section",
            ));
        }
        self.data
            .get(data_index as usize)
            .map(|_| ())
            .ok_or_else(|| WasmStateError::UnknownDataSegment { data_index }.into())
    }

    fn global(&self, index: u32) -> Result<&Global, WasmNumericVmError> {
        self.globals.get(index as usize).ok_or_else(|| {
            WasmStateError::UnknownGlobal {
                global_index: index,
            }
            .into()
        })
    }

    pub(super) fn validate_instruction(
        &self,
        opcode: u8,
        reader: &mut CodeReader<'_>,
        function: u32,
    ) -> Result<StackEffect, WasmNumericVmError> {
        use WasmValueType::I32;
        let offset = reader.offset().saturating_sub(1);
        if opcode == 0xfc {
            return extended::validate(self, reader, function);
        }
        if matches!(opcode, 0x23 | 0x24) {
            let index = reader.read_u32_leb(function)?;
            let global = self.global(index)?;
            let ty = global.value.value_type();
            if opcode == 0x24 && !global.mutable {
                return Err(WasmStateError::ImmutableGlobal {
                    global_index: index,
                }
                .into());
            }
            return Ok(StackEffect {
                pop: [if opcode == 0x24 { Some(ty) } else { None }, None, None],
                push: if opcode == 0x23 { Some(ty) } else { None },
            });
        }
        let Some((ty, width, store)) = memory_access(opcode) else {
            if matches!(opcode, 0x3f | 0x40) {
                if self.memory.is_none() {
                    return Err(invalid("memory instruction requires memory zero"));
                }
                memory_index(reader, function)?;
                return Ok(StackEffect {
                    pop: [if opcode == 0x40 { Some(I32) } else { None }, None, None],
                    push: Some(I32),
                });
            }
            return Err(WasmNumericVmError::UnsupportedOpcode {
                function_index: function,
                opcode,
                offset,
            });
        };
        if self.memory.is_none() {
            return Err(invalid("memory instruction requires memory zero"));
        }
        memarg(reader, function, width)?;
        Ok(StackEffect {
            pop: if store {
                [Some(ty), Some(I32), None]
            } else {
                [Some(I32), None, None]
            },
            push: if store { None } else { Some(ty) },
        })
    }

    fn instantiate(&self, limits: &WasmNumericLimits) -> Result<InstanceState, WasmNumericVmError> {
        let tables = self.tables.instantiate()?;
        let memory = if let Some(ty) = &self.memory {
            let maximum = ty.maximum.min(limits.max_memory_pages);
            if ty.minimum > maximum {
                return Err(WasmStateError::LimitExceeded {
                    resource: "initial memory pages".into(),
                    actual: u64::from(ty.minimum),
                    max: u64::from(maximum),
                }
                .into());
            }
            let bytes = u64::from(ty.minimum) * PAGE_BYTES;
            for (segment, data) in self.data.iter().enumerate() {
                let Some(offset) = data.offset else {
                    continue;
                };
                if u64::from(offset)
                    .checked_add(data.bytes.len() as u64)
                    .is_none_or(|end| end > bytes)
                {
                    return Err(WasmStateError::DataSegmentOutOfBounds {
                        segment,
                        offset,
                        length: data.bytes.len(),
                        memory_bytes: bytes,
                    }
                    .into());
                }
            }
            let length =
                usize::try_from(bytes).map_err(|_| WasmStateError::AllocationFailed { bytes })?;
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(length)
                .map_err(|_| WasmStateError::AllocationFailed { bytes })?;
            buffer.resize(length, 0);
            // Active segments apply in source order, so later overlaps win.
            for data in &self.data {
                let Some(offset) = data.offset else {
                    continue;
                };
                let start = offset as usize;
                buffer[start..start + data.bytes.len()].copy_from_slice(&data.bytes);
            }
            Some(LinearMemory {
                bytes: buffer,
                maximum,
            })
        } else {
            None
        };
        let mut globals = Vec::new();
        globals.try_reserve_exact(self.globals.len()).map_err(|_| {
            WasmStateError::AllocationFailed {
                bytes: (self.globals.len() as u64)
                    .saturating_mul(std::mem::size_of::<Global>() as u64),
            }
        })?;
        globals.extend(self.globals.iter().cloned());
        let mut data = Vec::new();
        data.try_reserve_exact(self.data.len())
            .map_err(|_| WasmStateError::AllocationFailed {
                bytes: (self.data.len() as u64)
                    .saturating_mul(std::mem::size_of::<Option<Arc<[u8]>>>() as u64),
            })?;
        data.extend(
            self.data
                .iter()
                .map(|segment| segment.offset.is_none().then(|| Arc::clone(&segment.bytes))),
        );
        // Active segments are dropped before the start function, but retain
        // their indices as empty entries. Passive segments are instance-local.
        Ok(InstanceState {
            memory,
            globals,
            tables,
            data,
            host_imports: None,
        })
    }
}

#[derive(Debug)]
struct LinearMemory {
    bytes: Vec<u8>,
    maximum: u32,
}

#[derive(Debug)]
pub(super) struct InstanceState {
    memory: Option<LinearMemory>,
    globals: Vec<Global>,
    tables: tables::InstanceTables,
    data: Vec<Option<Arc<[u8]>>>,
    host_imports: Option<WasmHostImports>,
}

/// A separately instantiated module. Repeated calls share only this instance's
/// memory and globals. Traps retain writes by previously completed instructions.
#[derive(Debug)]
pub struct WasmNumericInstance<'a> {
    vm: &'a WasmNumericVm,
    state: InstanceState,
    start_execution: Option<WasmNumericExecution>,
}

/// An owned instantiated module sharing an immutable `Arc<WasmNumericVm>`.
/// Suitable for long-lived JS `WebAssembly.Instance` objects held inside the
/// baseline interpreter without self-referential borrows (`g2vrp.20` / `ADR-0013`).
#[derive(Debug)]
pub struct WasmOwnedNumericInstance {
    vm: Arc<WasmNumericVm>,
    state: InstanceState,
    start_execution: Option<WasmNumericExecution>,
}

/// An instance that owns its immutable program through shared ownership.
/// This uses the borrowed instance's executor and state semantics without a
/// self-referential lifetime when retained in a JavaScript realm.
#[derive(Debug)]
pub struct OwnedWasmNumericInstance {
    vm: Arc<WasmNumericVm>,
    state: InstanceState,
}

pub(crate) struct JsWasmInstanceEnvelope {
    pub(crate) linear_memory_bytes: u64,
    pub(crate) table_bytes: u64,
    pub(crate) table_work: u64,
}

impl OwnedWasmNumericInstance {
    pub fn call_export(
        &mut self,
        name: &str,
        arguments: &[WasmBoundaryValue],
    ) -> Result<WasmNumericExecution, WasmNumericVmError> {
        self.vm
            .call_export_in_instance(name, arguments, &mut self.state)
    }
}

impl WasmNumericVm {
    /// Link explicit imports and execute startup once before publishing owned
    /// state. Resource pools and cancellation are identical to borrowed calls.
    pub fn instantiate_owned_with_imports(
        self: Arc<Self>,
        imports: WasmHostImports,
    ) -> Result<OwnedWasmNumericInstance, WasmNumericVmError> {
        let instance = self.instantiate_with_imports(imports)?;
        let WasmNumericInstance { state, .. } = instance;
        Ok(OwnedWasmNumericInstance { vm: self, state })
    }

    /// JS receives numeric functions. Mutable state, including funcref tables,
    /// stays inside the instance and is admitted before allocation or startup.
    pub(crate) fn javascript_instance_envelope(
        &self,
    ) -> Result<JsWasmInstanceEnvelope, WasmNumericVmError> {
        if !self.imports.is_empty() {
            return Err(invalid(
                "JavaScript wasm imports do not bind host functions",
            ));
        }
        if !self.state.exports.is_empty() {
            return Err(invalid(
                "JavaScript wasm modules currently expose numeric functions only; state exports are unsupported",
            ));
        }
        Ok(JsWasmInstanceEnvelope {
            linear_memory_bytes: self.state.memory.as_ref().map_or(0, |memory| {
                u64::from(memory.maximum.min(self.limits.max_memory_pages)) * PAGE_BYTES
            }),
            table_bytes: self.state.tables.instance_bytes(),
            table_work: self.state.tables.records() as u64,
        })
    }

    /// Initialize tables, globals and memory, then run the optional start
    /// function once before publishing the instance. A trap or resource refusal
    /// drops the unpublished state; no partially initialized instance escapes.
    /// Start execution has one configured instruction budget, shared by all its
    /// nested calls. Each later export invocation has a fresh invocation budget.
    pub fn instantiate(&self) -> Result<WasmNumericInstance<'_>, WasmNumericVmError> {
        self.instantiate_with_host_bindings(None)
    }

    /// Owned counterpart to [`Self::instantiate`] for JS `WebAssembly.Instance`
    /// storage. Runs the optional start function once before returning.
    pub fn instantiate_owned(
        self: Arc<Self>,
    ) -> Result<WasmOwnedNumericInstance, WasmNumericVmError> {
        let max_instructions = self.limits.max_instructions;
        self.instantiate_owned_with_budget(max_instructions).0
    }

    /// Owned instantiation with an explicit per-call instruction ceiling,
    /// returning both the result and exact Wasm instructions executed (including
    /// any instructions consumed before a `start`-function trap).
    pub fn instantiate_owned_with_budget(
        self: Arc<Self>,
        max_instructions: u64,
    ) -> (Result<WasmOwnedNumericInstance, WasmNumericVmError>, u64) {
        let mut state = match self.state.instantiate(&self.limits) {
            Ok(state) => state,
            Err(error) => return (Err(error), 0),
        };
        let mut start_instructions = 0u64;
        let start_execution = if let Some(start) = self.state.start {
            let mut effective_limits = self.limits.clone();
            effective_limits.max_instructions = self.limits.max_instructions.min(max_instructions);
            let mut meter = ExecutionMeter::new(&effective_limits);
            match self.invoke(start, &[], 1, &mut meter, &mut state) {
                Ok(results) => {
                    start_instructions = meter.instructions;
                    Some(WasmNumericExecution {
                        results,
                        instructions_executed: meter.instructions,
                        peak_stack_values: meter.peak_stack_values,
                        max_call_depth: meter.max_call_depth,
                    })
                }
                Err(error) => return (Err(error), meter.instructions),
            }
        } else {
            None
        };
        (
            Ok(WasmOwnedNumericInstance {
                vm: self,
                state,
                start_execution,
            }),
            start_instructions,
        )
    }

    fn instantiate_with_host_bindings(
        &self,
        host_imports: Option<WasmHostImports>,
    ) -> Result<WasmNumericInstance<'_>, WasmNumericVmError> {
        let mut state = self.state.instantiate(&self.limits)?;
        state.host_imports = host_imports;
        let start_execution = if let Some(start) = self.state.start {
            let mut meter = ExecutionMeter::new(&self.limits);
            let results = self.invoke(start, &[], 1, &mut meter, &mut state)?;
            Some(WasmNumericExecution {
                results,
                instructions_executed: meter.instructions,
                peak_stack_values: meter.peak_stack_values,
                max_call_depth: meter.max_call_depth,
            })
        } else {
            None
        };
        Ok(WasmNumericInstance {
            vm: self,
            state,
            start_execution,
        })
    }
}

impl<'vm> WasmNumericInstance<'vm> {
    /// Prepare a cooperatively scheduled export invocation without running any
    /// guest instruction. The returned handle owns its argument values, borrows
    /// this instance exclusively, and retains one budget across all resumes.
    /// Dropping it cancels unfinished work without rolling back completed effects.
    pub fn begin_call<'call>(
        &'call mut self,
        name: &str,
        arguments: &[WasmBoundaryValue],
    ) -> Result<activation::WasmCall<'call, 'vm>, WasmNumericVmError> {
        activation::WasmCall::new_export(self.vm, &mut self.state, name, arguments)
    }
}

impl WasmNumericInstance<'_> {
    /// Execution of the binary start function, distinct from later export-call
    /// metrics. None means no start section. State allocation/segment copying is
    /// not counted as guest execution. Inspection never reruns initialization.
    pub fn start_execution(&self) -> Option<&WasmNumericExecution> {
        self.start_execution.as_ref()
    }

    pub fn call_export(
        &mut self,
        name: &str,
        arguments: &[WasmBoundaryValue],
    ) -> Result<WasmNumericExecution, WasmNumericVmError> {
        self.vm
            .call_export_in_instance(name, arguments, &mut self.state)
    }

    /// Call an exported function bounded by `max_instructions`, returning both
    /// the outcome and exact Wasm instructions consumed even on trap.
    pub fn call_export_with_budget(
        &mut self,
        name: &str,
        arguments: &[WasmBoundaryValue],
        max_instructions: u64,
    ) -> (Result<WasmNumericExecution, WasmNumericVmError>, u64) {
        self.vm.call_export_in_instance_with_budget(
            name,
            arguments,
            &mut self.state,
            max_instructions,
        )
    }

    /// Read only a declared memory export. No memory is exposed under an
    /// undeclared name, and inspection grants no imported host capabilities.
    pub fn memory_export(&self, name: &str) -> Option<&[u8]> {
        if self.vm.state.export_kind(name) != Some(2) {
            return None;
        }
        self.state
            .memory
            .as_ref()
            .map(|memory| memory.bytes.as_slice())
    }

    /// Read a declared table export as module-local function indices or null.
    /// The slice grants neither mutation nor authority to invoke host imports.
    pub fn table_export(&self, name: &str) -> Option<&[Option<u32>]> {
        let &(1, index) = self.vm.state.exports.get(name)? else {
            return None;
        };
        self.state.tables.export(index)
    }

    /// Inspect the current value of a declared numeric global export. Mutable
    /// globals still change only through validated guest global.set operations.
    pub fn global_export(&self, name: &str) -> Option<&WasmBoundaryValue> {
        let &(3, index) = self.vm.state.exports.get(name)? else {
            return None;
        };
        self.state
            .globals
            .get(index as usize)
            .map(|global| &global.value)
    }
}

impl WasmOwnedNumericInstance {
    pub fn vm(&self) -> &WasmNumericVm {
        &self.vm
    }

    pub fn start_execution(&self) -> Option<&WasmNumericExecution> {
        self.start_execution.as_ref()
    }

    pub fn call_export(
        &mut self,
        name: &str,
        arguments: &[WasmBoundaryValue],
    ) -> Result<WasmNumericExecution, WasmNumericVmError> {
        self.vm
            .call_export_in_instance(name, arguments, &mut self.state)
    }

    /// Call an exported function bounded by `max_instructions`, returning both
    /// the outcome and exact Wasm instructions consumed even on trap.
    pub fn call_export_with_budget(
        &mut self,
        name: &str,
        arguments: &[WasmBoundaryValue],
        max_instructions: u64,
    ) -> (Result<WasmNumericExecution, WasmNumericVmError>, u64) {
        self.vm.call_export_in_instance_with_budget(
            name,
            arguments,
            &mut self.state,
            max_instructions,
        )
    }

    /// Call a module function directly by `function_index` (supporting table
    /// funcref invocations for non-directly-exported functions as well as
    /// canonical export dispatch), bounded by `max_instructions`.
    pub fn call_function_with_budget(
        &mut self,
        function_index: u32,
        arguments: &[WasmBoundaryValue],
        max_instructions: u64,
    ) -> (Result<WasmNumericExecution, WasmNumericVmError>, u64) {
        self.vm.call_function_in_instance_with_budget(
            function_index,
            arguments,
            &mut self.state,
            max_instructions,
        )
    }

    pub fn table_export_len(&self, name: &str) -> Option<u32> {
        let index = self.vm.state.table_export_index(name)?;
        self.state.tables.size(index).ok()
    }

    pub fn table_export_max(&self, name: &str) -> Option<u32> {
        let index = self.vm.state.table_export_index(name)?;
        self.state.tables.maximum(index).ok()
    }

    pub fn table_export_get(
        &self,
        name: &str,
        element_index: u32,
    ) -> Result<Option<u32>, WasmNumericVmError> {
        let index = self.vm.state.table_export_index(name).ok_or_else(|| {
            WasmNumericVmError::UnknownExport {
                name: name.to_string(),
            }
        })?;
        self.state.tables.get(index, element_index)
    }

    pub fn table_export_set(
        &mut self,
        name: &str,
        element_index: u32,
        function_index: Option<u32>,
    ) -> Result<(), WasmNumericVmError> {
        let index = self.vm.state.table_export_index(name).ok_or_else(|| {
            WasmNumericVmError::UnknownExport {
                name: name.to_string(),
            }
        })?;
        if let Some(fn_idx) = function_index {
            self.vm.function_signature(fn_idx)?;
        }
        self.state.tables.set(index, element_index, function_index)
    }

    pub fn grow_table_export(
        &mut self,
        name: &str,
        delta: u32,
        init: Option<u32>,
    ) -> Result<u32, WasmNumericVmError> {
        let index = self.vm.state.table_export_index(name).ok_or_else(|| {
            WasmNumericVmError::UnknownExport {
                name: name.to_string(),
            }
        })?;
        if let Some(fn_idx) = init {
            self.vm.function_signature(fn_idx)?;
        }
        self.state
            .tables
            .grow(index, delta, init, self.vm.limits.max_state_entries)
    }

    pub fn memory_export(&self, name: &str) -> Option<&[u8]> {
        if self.vm.state.export_kind(name) != Some(2) {
            return None;
        }
        self.state
            .memory
            .as_ref()
            .map(|memory| memory.bytes.as_slice())
    }

    pub fn memory_export_mut(&mut self, name: &str) -> Option<&mut [u8]> {
        if self.vm.state.export_kind(name) != Some(2) {
            return None;
        }
        self.state
            .memory
            .as_mut()
            .map(|memory| memory.bytes.as_mut_slice())
    }

    pub fn memory_export_max_pages(&self, name: &str) -> Option<u32> {
        if self.vm.state.export_kind(name) != Some(2) {
            return None;
        }
        self.state.memory.as_ref().map(|memory| memory.maximum)
    }

    /// Grow an exported linear memory by `delta_pages` under the module's
    /// configured limits. Returns the previous page count or `-1` when growth
    /// exceeds the memory's declared/configured maximum.
    pub fn grow_memory_export(
        &mut self,
        name: &str,
        delta_pages: u32,
    ) -> Result<i32, WasmNumericVmError> {
        if self.vm.state.export_kind(name) != Some(2) {
            return Err(WasmNumericVmError::UnknownExport {
                name: name.to_string(),
            });
        }
        let memory =
            self.state
                .memory
                .as_mut()
                .ok_or_else(|| WasmNumericVmError::UnknownExport {
                    name: name.to_string(),
                })?;
        let mut meter = ExecutionMeter::new(&self.vm.limits);
        memory.grow(delta_pages, &mut meter)
    }

    pub fn global_export(&self, name: &str) -> Option<(&WasmBoundaryValue, bool)> {
        let &(3, index) = self.vm.state.exports.get(name)? else {
            return None;
        };
        self.state
            .globals
            .get(index as usize)
            .map(|global| (&global.value, global.mutable))
    }

    pub fn set_global_export(
        &mut self,
        name: &str,
        value: WasmBoundaryValue,
    ) -> Result<(), WasmNumericVmError> {
        let &(kind, index) =
            self.vm
                .state
                .exports
                .get(name)
                .ok_or_else(|| WasmNumericVmError::UnknownExport {
                    name: name.to_string(),
                })?;
        if kind != 3 {
            return Err(WasmNumericVmError::ExportIsNotFunction {
                name: name.to_string(),
                kind,
            });
        }
        let global =
            self.state
                .globals
                .get_mut(index as usize)
                .ok_or(WasmStateError::UnknownGlobal {
                    global_index: index,
                })?;
        if !global.mutable {
            return Err(WasmStateError::ImmutableGlobal {
                global_index: index,
            }
            .into());
        }
        let expected = global.value.value_type();
        let actual = value.value_type();
        if expected != actual {
            return Err(WasmNumericVmError::TypeMismatch {
                function_index: 0,
                value_index: index as usize,
                expected,
                actual,
            });
        }
        global.value = value;
        Ok(())
    }

    pub fn estimated_memory_bytes(&self) -> u64 {
        let memory_bytes = self
            .state
            .memory
            .as_ref()
            .map_or(0u64, |memory| memory.bytes.len() as u64);
        let globals_bytes = (self.state.globals.len() as u64).saturating_mul(32);
        let tables_bytes = (self.state.tables.total_slots() as u64).saturating_mul(8);
        let data_bytes = (self.state.data.len() as u64).saturating_mul(24);
        memory_bytes
            .saturating_add(globals_bytes)
            .saturating_add(tables_bytes)
            .saturating_add(data_bytes)
            .saturating_add(128)
    }
}


fn constant_offset(
    reader: &mut ByteReader<'_>,
    limits: &WasmNumericLimits,
    globals: &[Global],
) -> Result<u32, WasmNumericVmError> {
    match numeric_constant(reader, limits, globals)? {
        WasmBoundaryValue::I32(offset) => Ok(offset as u32),
        _ => Err(invalid("segment offset must have type i32")),
    }
}

fn constant_operand(
    opcode: u8,
    reader: &mut ByteReader<'_>,
    globals: &[Global],
) -> Result<WasmBoundaryValue, WasmNumericVmError> {
    Ok(match opcode {
        0x23 => {
            let index = reader.read_u32_leb()?;
            let global = globals
                .get(index as usize)
                .ok_or_else(|| invalid(format!("unknown constant global {index}")))?;
            if global.mutable {
                return Err(invalid("constant expressions require immutable globals"));
            }
            global.value.clone()
        }
        0x41 => {
            let (value, length) = read_i32_leb(reader.remaining())?;
            reader.offset += length;
            WasmBoundaryValue::I32(value)
        }
        0x42 => {
            let (value, length) = read_i64_leb(reader.remaining())?;
            reader.offset += length;
            WasmBoundaryValue::I64(value)
        }
        0x43 => WasmBoundaryValue::F32Bits(u32::from_le_bytes(
            reader
                .read_bytes(4)?
                .try_into()
                .map_err(|_| invalid("invalid f32 initializer"))?,
        )),
        0x44 => WasmBoundaryValue::F64Bits(u64::from_le_bytes(
            reader
                .read_bytes(8)?
                .try_into()
                .map_err(|_| invalid("invalid f64 initializer"))?,
        )),
        _ => return Err(invalid("unsupported numeric constant expression")),
    })
}

fn numeric_constant(
    reader: &mut ByteReader<'_>,
    limits: &WasmNumericLimits,
    globals: &[Global],
) -> Result<WasmBoundaryValue, WasmNumericVmError> {
    use WasmBoundaryValue::{I32, I64};

    // Keep the top operand inline so a single constant needs no allocation.
    let first = reader.read_u8()?;
    let mut top = constant_operand(first, reader, globals)?;
    let mut lower = Vec::new();
    loop {
        let opcode = reader.read_u8()?;
        match opcode {
            0x0b if lower.is_empty() => return Ok(top),
            0x0b => {
                return Err(invalid(
                    "constant expression must produce exactly one value",
                ));
            }
            0x6a..=0x6c | 0x7c..=0x7e => {
                let left = lower
                    .pop()
                    .ok_or_else(|| invalid("constant expression stack underflow"))?;
                top = match (opcode, left, top) {
                    (0x6a, I32(a), I32(b)) => I32(a.wrapping_add(b)),
                    (0x6b, I32(a), I32(b)) => I32(a.wrapping_sub(b)),
                    (0x6c, I32(a), I32(b)) => I32(a.wrapping_mul(b)),
                    (0x7c, I64(a), I64(b)) => I64(a.wrapping_add(b)),
                    (0x7d, I64(a), I64(b)) => I64(a.wrapping_sub(b)),
                    (0x7e, I64(a), I64(b)) => I64(a.wrapping_mul(b)),
                    _ => return Err(invalid("constant expression operand type mismatch")),
                };
            }
            _ => {
                let value = constant_operand(opcode, reader, globals)?;
                let depth = lower.len().saturating_add(2);
                if depth > limits.max_stack_values {
                    return Err(WasmNumericVmError::StackLimitExceeded {
                        max: limits.max_stack_values,
                    });
                }
                if depth > limits.max_live_values {
                    return Err(WasmNumericVmError::LiveValueLimitExceeded {
                        actual: depth,
                        max: limits.max_live_values,
                    });
                }
                lower
                    .try_reserve(1)
                    .map_err(|_| WasmStateError::AllocationFailed {
                        bytes: (depth as u64)
                            .saturating_mul(std::mem::size_of::<WasmBoundaryValue>() as u64),
                    })?;
                lower.push(top);
                top = value;
            }
        }
    }
}

fn memory_index(reader: &mut CodeReader<'_>, function: u32) -> Result<(), WasmNumericVmError> {
    // The single-memory encoding requires the literal reserved zero byte.
    if reader.read_u8(function)? != 0 {
        return Err(invalid("memory index must be the reserved zero byte"));
    }
    Ok(())
}

fn memarg(
    reader: &mut CodeReader<'_>,
    function: u32,
    width: usize,
) -> Result<u32, WasmNumericVmError> {
    let alignment = reader.read_u32_leb(function)?;
    let offset = reader.read_u32_leb(function)?;
    if alignment > width.trailing_zeros() {
        return Err(invalid("memory alignment exceeds natural alignment"));
    }
    Ok(offset)
}

fn memory_access(opcode: u8) -> Option<(WasmValueType, usize, bool)> {
    use WasmValueType::{F32, F64, I32, I64};
    Some(match opcode {
        0x28 => (I32, 4, false),
        0x29 => (I64, 8, false),
        0x2a => (F32, 4, false),
        0x2b => (F64, 8, false),
        0x2c | 0x2d => (I32, 1, false),
        0x2e | 0x2f => (I32, 2, false),
        0x30 | 0x31 => (I64, 1, false),
        0x32 | 0x33 => (I64, 2, false),
        0x34 | 0x35 => (I64, 4, false),
        0x36 => (I32, 4, true),
        0x37 => (I64, 8, true),
        0x38 => (F32, 4, true),
        0x39 => (F64, 8, true),
        0x3a => (I32, 1, true),
        0x3b => (I32, 2, true),
        0x3c => (I64, 1, true),
        0x3d => (I64, 2, true),
        0x3e => (I64, 4, true),
        _ => return None,
    })
}

impl LinearMemory {
    fn pages(&self) -> u32 {
        (self.bytes.len() as u64 / PAGE_BYTES) as u32
    }

    fn range(
        &self,
        address: u32,
        offset: u32,
        width: usize,
    ) -> Result<std::ops::Range<usize>, WasmNumericVmError> {
        // The effective address is a 33-bit sum, NOT a wrapping i32 addition.
        let start = u64::from(address) + u64::from(offset);
        let end = start + width as u64;
        if end > self.bytes.len() as u64 {
            return Err(WasmStateError::MemoryOutOfBounds {
                address: start,
                width: width as u64,
                memory_bytes: self.bytes.len() as u64,
            }
            .into());
        }
        Ok(start as usize..end as usize)
    }

    fn grow(
        &mut self,
        pages: u32,
        meter: &mut ExecutionMeter<'_>,
    ) -> Result<i32, WasmNumericVmError> {
        let old = self.pages();
        let Some(new) = old.checked_add(pages).filter(|new| *new <= self.maximum) else {
            return Ok(-1);
        };
        let Some(length) = u64::from(new)
            .checked_mul(PAGE_BYTES)
            .and_then(|n| usize::try_from(n).ok())
        else {
            return Ok(-1);
        };
        let additional = length - self.bytes.len();
        // Charge zero-initialization work before allocating or changing size.
        // Budget refusal is an embedding fault, not guest-catchable grow -1.
        meter.charge_work((additional as u64).div_ceil(64))?;
        if self.bytes.try_reserve_exact(additional).is_err() {
            return Ok(-1);
        }
        self.bytes.resize(length, 0);
        Ok(old as i32)
    }
}

impl InstanceState {
    pub(super) fn indirect_callee(
        &self,
        vm: &WasmNumericVm,
        type_index: u32,
        table: u32,
        element: u32,
        meter: &mut ExecutionMeter<'_>,
    ) -> Result<u32, WasmNumericVmError> {
        self.tables.resolve(vm, type_index, table, element, meter)
    }

    pub(super) fn execute(
        &mut self,
        opcode: u8,
        reader: &mut CodeReader<'_>,
        stack: &mut Vec<WasmBoundaryValue>,
        meter: &mut ExecutionMeter<'_>,
        function: u32,
    ) -> Result<(), WasmNumericVmError> {
        if opcode == 0xfc {
            return extended::execute(self, reader, stack, meter, function);
        }
        if matches!(opcode, 0x23 | 0x24) {
            let index = reader.read_u32_leb(function)?;
            let global =
                self.globals
                    .get_mut(index as usize)
                    .ok_or(WasmStateError::UnknownGlobal {
                        global_index: index,
                    })?;
            if opcode == 0x23 {
                return push_value(stack, global.value.clone(), meter);
            }
            if !global.mutable {
                return Err(WasmStateError::ImmutableGlobal {
                    global_index: index,
                }
                .into());
            }
            let value = pop_value(stack, function, opcode)?;
            ensure_same_type(
                function,
                index as usize,
                global.value.value_type(),
                value.value_type(),
            )?;
            global.value = value;
            return Ok(());
        }
        let memory = self
            .memory
            .as_mut()
            .ok_or_else(|| invalid("missing validated memory"))?;
        if matches!(opcode, 0x3f | 0x40) {
            memory_index(reader, function)?;
            let result = if opcode == 0x3f {
                memory.pages() as i32
            } else {
                let pages = expect_i32(pop_value(stack, function, opcode)?, function, 0)? as u32;
                memory.grow(pages, meter)?
            };
            return push_value(stack, WasmBoundaryValue::I32(result), meter);
        }
        let (ty, width, store) =
            memory_access(opcode).ok_or_else(|| invalid("unknown validated state instruction"))?;
        let offset = memarg(reader, function, width)?;
        if store {
            let value = pop_value(stack, function, opcode)?;
            ensure_same_type(function, 1, ty, value.value_type())?;
            let address = expect_i32(pop_value(stack, function, opcode)?, function, 0)? as u32;
            let range = memory.range(address, offset, width)?;
            let bits = match value {
                WasmBoundaryValue::I32(n) => u64::from(n as u32),
                WasmBoundaryValue::I64(n) => n as u64,
                WasmBoundaryValue::F32Bits(n) => u64::from(n),
                WasmBoundaryValue::F64Bits(n) => n,
            };
            // The entire range is checked before the first byte changes.
            memory.bytes[range].copy_from_slice(&bits.to_le_bytes()[..width]);
        } else {
            let address = expect_i32(pop_value(stack, function, opcode)?, function, 0)? as u32;
            let range = memory.range(address, offset, width)?;
            let mut bytes = [0_u8; 8];
            bytes[..width].copy_from_slice(&memory.bytes[range]);
            let unsigned = u64::from_le_bytes(bytes);
            let signed = match opcode {
                0x2c | 0x30 => (unsigned as i8) as i64,
                0x2e | 0x32 => (unsigned as i16) as i64,
                0x34 => (unsigned as i32) as i64,
                _ => unsigned as i64,
            };
            let value = match ty {
                WasmValueType::I32 => WasmBoundaryValue::I32(signed as i32),
                WasmValueType::I64 => WasmBoundaryValue::I64(signed),
                WasmValueType::F32 => WasmBoundaryValue::F32Bits(unsigned as u32),
                WasmValueType::F64 => WasmBoundaryValue::F64Bits(unsigned),
            };
            push_value(stack, value, meter)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leb(mut n: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let byte = (n & 127) as u8;
            n >>= 7;
            bytes.push(byte | if n == 0 { 0 } else { 128 });
            if n == 0 {
                return bytes;
            }
        }
    }

    fn signed(mut n: i32) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let byte = (n & 127) as u8;
            n >>= 7;
            let done = (n == 0 && byte & 64 == 0) || (n == -1 && byte & 64 != 0);
            bytes.push(byte | if done { 0 } else { 128 });
            if done {
                return bytes;
            }
        }
    }

    fn section(module: &mut Vec<u8>, id: u8, bytes: &[u8]) {
        module.push(id);
        module.extend(leb(bytes.len()));
        module.extend(bytes);
    }

    fn data(segments: &[(i32, &[u8])]) -> Vec<u8> {
        let mut bytes = leb(segments.len());
        for (index, (offset, contents)) in segments.iter().enumerate() {
            // Exercise both active-segment encodings, including explicit zero.
            if index % 2 == 0 {
                bytes.push(0);
            } else {
                bytes.extend([2, 0]);
            }
            bytes.push(0x41);
            bytes.extend(signed(*offset));
            bytes.push(0x0b);
            bytes.extend(leb(contents.len()));
            bytes.extend(*contents);
        }
        bytes
    }

    fn module(
        params: &[u8],
        results: &[u8],
        code: &[u8],
        memory: Option<&[u8]>,
        data: Option<&[u8]>,
    ) -> Vec<u8> {
        module_with_globals(params, results, code, memory, data, None)
    }

    fn module_with_globals(
        params: &[u8],
        results: &[u8],
        code: &[u8],
        memory: Option<&[u8]>,
        data: Option<&[u8]>,
        globals: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut types = vec![1, 0x60];
        types.extend(leb(params.len()));
        types.extend(params);
        types.extend(leb(results.len()));
        types.extend(results);
        section(&mut bytes, 1, &types);
        section(&mut bytes, 3, &[1, 0]);
        if let Some(memory) = memory {
            section(&mut bytes, 5, memory);
        }
        if let Some(globals) = globals {
            section(&mut bytes, 6, globals);
        }
        let mut exports = vec![
            1 + u8::from(memory.is_some()) + u8::from(globals.is_some()),
            1,
            b'f',
            0,
            0,
        ];
        if memory.is_some() {
            exports.extend([1, b'm', 2, 0]);
        }
        if globals.is_some() {
            exports.extend([1, b'g', 3, 0]);
        }
        section(&mut bytes, 7, &exports);
        let mut bodies = vec![1];
        bodies.extend(leb(code.len() + 1));
        bodies.push(0); // no additional locals
        bodies.extend(code);
        section(&mut bytes, 10, &bodies);
        if let Some(data) = data {
            section(&mut bytes, 11, data);
        }
        bytes
    }

    fn parse(bytes: &[u8]) -> WasmNumericVm {
        WasmNumericVm::parse(bytes, WasmNumericLimits::default()).unwrap()
    }

    #[test]
    fn every_load_width_and_signedness_executes() {
        use WasmBoundaryValue::{F32Bits, F64Bits, I32, I64};
        for (opcode, result_type, expected) in [
            (0x28, 0x7f, I32(-1)),
            (0x29, 0x7e, I64(-1)),
            (0x2a, 0x7d, F32Bits(u32::MAX)),
            (0x2b, 0x7c, F64Bits(u64::MAX)),
            (0x2c, 0x7f, I32(-1)),
            (0x2d, 0x7f, I32(255)),
            (0x2e, 0x7f, I32(-1)),
            (0x2f, 0x7f, I32(65_535)),
            (0x30, 0x7e, I64(-1)),
            (0x31, 0x7e, I64(255)),
            (0x32, 0x7e, I64(-1)),
            (0x33, 0x7e, I64(65_535)),
            (0x34, 0x7e, I64(-1)),
            (0x35, 0x7e, I64(4_294_967_295)),
        ] {
            let bytes = module(
                &[0x7f],
                &[result_type],
                &[0x20, 0, opcode, 0, 1, 0x0b],
                Some(&[1, 1, 1, 2]),
                Some(&data(&[(1, &[255; 8])])),
            );
            let vm = parse(&bytes);
            let result = vm.call_export("f", &[I32(0)]).unwrap();
            assert_eq!(result.results, [expected], "opcode {opcode:#x}");
        }
    }

    #[test]
    fn every_store_width_preserves_exact_bits_and_adjacent_bytes() {
        use WasmBoundaryValue::{F32Bits, F64Bits, I32, I64};
        for (opcode, parameter_type, value, width, bits) in [
            (0x36, 0x7f, I32(0x1234_5678), 4, 0x1234_5678_u64),
            (
                0x37,
                0x7e,
                I64(0x0123_4567_89ab_cdef),
                8,
                0x0123_4567_89ab_cdef,
            ),
            (0x38, 0x7d, F32Bits(0x7fa1_2345), 4, 0x7fa1_2345),
            (
                0x39,
                0x7c,
                F64Bits(0x7ff0_0000_0000_0042),
                8,
                0x7ff0_0000_0000_0042,
            ),
            (0x3a, 0x7f, I32(0x1234_5678), 1, 0x1234_5678),
            (0x3b, 0x7f, I32(0x1234_5678), 2, 0x1234_5678),
            (
                0x3c,
                0x7e,
                I64(0x0123_4567_89ab_cdef),
                1,
                0x0123_4567_89ab_cdef,
            ),
            (
                0x3d,
                0x7e,
                I64(0x0123_4567_89ab_cdef),
                2,
                0x0123_4567_89ab_cdef,
            ),
            (
                0x3e,
                0x7e,
                I64(0x0123_4567_89ab_cdef),
                4,
                0x0123_4567_89ab_cdef,
            ),
        ] {
            let bytes = module(
                &[0x7f, parameter_type],
                &[],
                &[0x20, 0, 0x20, 1, opcode, 0, 1, 0x0b],
                Some(&[1, 1, 1, 2]),
                Some(&data(&[(0, &[0xaa; 16])])),
            );
            let vm = parse(&bytes);
            let mut instance = vm.instantiate().unwrap();
            assert!(
                instance
                    .call_export("f", &[I32(0), value])
                    .unwrap()
                    .results
                    .is_empty()
            );
            let memory = instance.memory_export("m").unwrap();
            assert_eq!(
                &memory[1..1 + width],
                &bits.to_le_bytes()[..width],
                "opcode {opcode:#x}"
            );
            assert_eq!(memory[0], 0xaa);
            assert_eq!(memory[1 + width], 0xaa);
            assert!(instance.memory_export("undeclared").is_none());
        }
    }

    #[test]
    fn calls_share_instance_memory_but_instances_are_isolated() {
        let bytes = module(
            &[0x7f],
            &[0x7f],
            &[
                0x41, 0, 0x41, 0, 0x28, 2, 0, 0x20, 0, 0x6a, 0x36, 2, 0, 0x41, 0, 0x28, 2, 0, 0x0b,
            ],
            Some(&[1, 1, 1, 2]),
            None,
        );
        let vm = parse(&bytes);
        let mut a = vm.instantiate().unwrap();
        let mut b = vm.instantiate().unwrap();
        assert_eq!(
            a.call_export("f", &[WasmBoundaryValue::I32(1)])
                .unwrap()
                .results,
            [WasmBoundaryValue::I32(1)]
        );
        assert_eq!(
            a.call_export("f", &[WasmBoundaryValue::I32(2)])
                .unwrap()
                .results,
            [WasmBoundaryValue::I32(3)]
        );
        assert_eq!(
            b.call_export("f", &[WasmBoundaryValue::I32(2)])
                .unwrap()
                .results,
            [WasmBoundaryValue::I32(2)]
        );
        assert_eq!(
            vm.call_export("f", &[WasmBoundaryValue::I32(1)]).unwrap(),
            vm.call_export("f", &[WasmBoundaryValue::I32(1)]).unwrap()
        );
        assert!(matches!(
            a.call_export("m", &[]),
            Err(WasmNumericVmError::ExportIsNotFunction { kind: 2, .. })
        ));
    }

    #[test]
    fn data_segments_initialize_in_order_and_allow_empty_end_boundary() {
        let bytes = module(
            &[],
            &[],
            &[0x0b],
            Some(&[1, 0, 1]),
            Some(&data(&[(0, b"abcd"), (1, b"XY"), (65_536, b"")])),
        );
        let vm = parse(&bytes);
        let instance = vm.instantiate().unwrap();
        let memory = instance.memory_export("m").unwrap();
        assert_eq!(&memory[..5], b"aXYd\0");
        assert_eq!(memory.len(), 65_536);
        assert!(memory[4..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn invalid_data_bounds_fail_at_instantiation_not_validation() {
        for (offset, contents) in [
            (65_535, b"XY".as_slice()),
            (65_537, b"".as_slice()),
            (-1, b"".as_slice()),
        ] {
            let bytes = module(
                &[],
                &[],
                &[0x0b],
                Some(&[1, 0, 1]),
                Some(&data(&[(offset, contents)])),
            );
            let vm = parse(&bytes);
            assert!(matches!(
                vm.instantiate(),
                Err(WasmNumericVmError::State(
                    WasmStateError::DataSegmentOutOfBounds { .. }
                ))
            ));
        }
    }

    #[test]
    fn failed_store_is_atomic_and_effective_addresses_do_not_wrap() {
        for (address, offset) in [(65_534, 0), (-1, 1), (1, u32::MAX)] {
            let mut code = vec![0x20, 0, 0x41, 9, 0x36, 0];
            code.extend(leb(offset as usize));
            code.push(0x0b);
            let bytes = module(
                &[0x7f],
                &[],
                &code,
                Some(&[1, 0, 1]),
                Some(&data(&[(0, b"sentinel")])),
            );
            let vm = parse(&bytes);
            let mut instance = vm.instantiate().unwrap();
            let before = instance.memory_export("m").unwrap().to_vec();
            assert!(matches!(
                instance.call_export("f", &[WasmBoundaryValue::I32(address)]),
                Err(WasmNumericVmError::State(
                    WasmStateError::MemoryOutOfBounds { .. }
                ))
            ));
            assert_eq!(instance.memory_export("m").unwrap(), before);
        }
    }

    #[test]
    fn later_trap_does_not_roll_back_completed_guest_stores() {
        let bytes = module(
            &[0x7f],
            &[],
            &[
                0x41, 0, 0x41, 7, 0x36, 2, 0, 0x20, 0, 0x41, 9, 0x36, 2, 0, 0x0b,
            ],
            Some(&[1, 0, 1]),
            None,
        );
        let vm = parse(&bytes);
        let mut instance = vm.instantiate().unwrap();
        assert!(
            instance
                .call_export("f", &[WasmBoundaryValue::I32(65_535)])
                .is_err()
        );
        assert_eq!(
            &instance.memory_export("m").unwrap()[..4],
            &7_i32.to_le_bytes()
        );
    }

    #[test]
    fn growth_preserves_prefix_zeroes_tail_and_refuses_without_mutation() {
        let bytes = module(
            &[0x7f],
            &[0x7f],
            &[0x20, 0, 0x40, 0, 0x0b],
            Some(&[1, 1, 1, 2]),
            Some(&data(&[(0, b"keep")])),
        );
        let vm = parse(&bytes);
        let mut instance = vm.instantiate().unwrap();
        for (delta, expected, length) in [
            (1, 1, 131_072),
            (1, -1, 131_072),
            (-1, -1, 131_072),
            (0, 2, 131_072),
        ] {
            assert_eq!(
                instance
                    .call_export("f", &[WasmBoundaryValue::I32(delta)])
                    .unwrap()
                    .results,
                [WasmBoundaryValue::I32(expected)]
            );
            let memory = instance.memory_export("m").unwrap();
            assert_eq!(memory.len(), length);
            assert_eq!(&memory[..4], b"keep");
            assert!(memory[4..].iter().all(|byte| *byte == 0));
        }
    }

    #[test]
    fn memory_size_and_zero_initial_memory_are_supported() {
        let bytes = module(&[], &[0x7f], &[0x3f, 0, 0x0b], Some(&[1, 0, 0]), None);
        let vm = parse(&bytes);
        let mut instance = vm.instantiate().unwrap();
        assert_eq!(
            instance.call_export("f", &[]).unwrap().results,
            [WasmBoundaryValue::I32(0)]
        );
        assert_eq!(instance.memory_export("m"), Some([].as_slice()));
    }

    #[test]
    fn embedding_memory_and_work_limits_are_enforced_before_mutation() {
        let bytes = module(
            &[0x7f],
            &[0x7f],
            &[0x20, 0, 0x40, 0, 0x0b],
            Some(&[1, 1, 1, 2]),
            None,
        );
        let vm = WasmNumericVm::parse(
            &bytes,
            WasmNumericLimits {
                max_memory_pages: 1,
                ..WasmNumericLimits::default()
            },
        )
        .unwrap();
        let mut instance = vm.instantiate().unwrap();
        assert_eq!(
            instance
                .call_export("f", &[WasmBoundaryValue::I32(1)])
                .unwrap()
                .results,
            [WasmBoundaryValue::I32(-1)]
        );
        let vm = WasmNumericVm::parse(
            &bytes,
            WasmNumericLimits {
                max_memory_pages: 0,
                ..WasmNumericLimits::default()
            },
        )
        .unwrap();
        assert!(matches!(
            vm.instantiate(),
            Err(WasmNumericVmError::State(
                WasmStateError::LimitExceeded { .. }
            ))
        ));
        let vm = WasmNumericVm::parse(
            &bytes,
            WasmNumericLimits {
                max_instructions: 3,
                ..WasmNumericLimits::default()
            },
        )
        .unwrap();
        let mut instance = vm.instantiate().unwrap();
        assert!(matches!(
            instance.call_export("f", &[WasmBoundaryValue::I32(1)]),
            Err(WasmNumericVmError::InstructionBudgetExceeded { .. })
        ));
        assert_eq!(instance.memory_export("m").unwrap().len(), 65_536);
    }

    #[test]
    fn malformed_memory_immediates_are_rejected_even_in_dead_code() {
        for code in [
            vec![0x00, 0x28, 3, 0, 0x0b],    // excessive i32 alignment
            vec![0x00, 0x3f, 1, 0x0b],       // unsupported memory index
            vec![0x00, 0x3f, 0x80, 0, 0x0b], // reserved byte is not padded LEB
            vec![0x00, 0x28, 0, 0x80, 0x80, 0x80, 0x80, 0x10, 0x0b], // offset overflow
            vec![0x41, 0, 0x42, 1, 0x36, 2, 0, 0x0b], // i64 supplied to i32.store
        ] {
            assert!(
                WasmNumericVm::parse(
                    &module(&[], &[], &code, Some(&[1, 0, 1]), None),
                    WasmNumericLimits::default()
                )
                .is_err(),
                "{code:?}"
            );
        }
        assert!(
            WasmNumericVm::parse(
                &module(&[], &[0x7f], &[0x3f, 0, 0x0b], None, None),
                WasmNumericLimits::default()
            )
            .is_err()
        );
    }

    #[test]
    fn invalid_memory_declarations_and_unsupported_state_fail_closed() {
        for memory in [
            vec![2],
            vec![1, 2, 0, 1],
            vec![1, 4, 0],
            vec![1, 1, 2, 1],
            vec![1, 0, 0x81, 0x80, 4],
        ] {
            assert!(
                WasmNumericVm::parse(
                    &module(&[], &[], &[0x0b], Some(&memory), None),
                    WasmNumericLimits::default()
                )
                .is_err(),
                "{memory:?}"
            );
        }
        let bytes = module(
            &[],
            &[],
            &[0x0b],
            Some(&[1, 0, 1]),
            Some(&data(&[(0, b"x")])),
        );
        assert!(matches!(
            WasmNumericVm::parse(
                &bytes,
                WasmNumericLimits {
                    max_state_entries: 0,
                    ..WasmNumericLimits::default()
                }
            ),
            Err(WasmNumericVmError::State(
                WasmStateError::LimitExceeded { .. }
            ))
        ));
        // Mode 1 is now executable passive data (covered in data_tests).
        // Keep the fail-closed assertion for the invalid mode 3 instead.
        let unsupported = module(&[], &[], &[0x0b], Some(&[1, 0, 1]), Some(&[1, 3, 1, 42]));
        assert!(WasmNumericVm::parse(&unsupported, WasmNumericLimits::default()).is_err());
    }

    fn global_section(ty: u8, mutable: bool, expression: &[u8]) -> Vec<u8> {
        let mut bytes = vec![1, ty, u8::from(mutable)];
        bytes.extend(expression);
        bytes
    }

    #[test]
    fn numeric_global_initializers_and_get_preserve_exact_bits() {
        use WasmBoundaryValue::{F32Bits, F64Bits, I32, I64};
        for (ty, expression, expected) in [
            (
                0x7f,
                vec![0x41, 0x80, 0x80, 0x80, 0x80, 0x78, 0x0b],
                I32(i32::MIN),
            ),
            (
                0x7e,
                vec![
                    0x42, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x7f, 0x0b,
                ],
                I64(i64::MIN),
            ),
            (0x7d, vec![0x43, 0, 0, 0, 0x80, 0x0b], F32Bits(0x8000_0000)),
            (
                0x7d,
                vec![0x43, 0x45, 0x23, 0xa1, 0x7f, 0x0b],
                F32Bits(0x7fa1_2345),
            ),
            (
                0x7c,
                vec![0x44, 0, 0, 0, 0, 0, 0, 0, 0x80, 0x0b],
                F64Bits(0x8000_0000_0000_0000),
            ),
            (
                0x7c,
                vec![0x44, 0x42, 0, 0, 0, 0, 0, 0xf0, 0x7f, 0x0b],
                F64Bits(0x7ff0_0000_0000_0042),
            ),
        ] {
            let bytes = module_with_globals(
                &[],
                &[ty],
                &[0x23, 0, 0x0b],
                None,
                None,
                Some(&global_section(ty, false, &expression)),
            );
            let vm = parse(&bytes);
            let mut instance = vm.instantiate().unwrap();
            assert_eq!(instance.global_export("g"), Some(&expected));
            assert_eq!(instance.call_export("f", &[]).unwrap().results, [expected]);
            assert!(instance.global_export("hidden").is_none());
            assert!(instance.global_export("f").is_none());
            assert!(instance.memory_export("g").is_none());
            assert!(matches!(
                instance.call_export("g", &[]),
                Err(WasmNumericVmError::ExportIsNotFunction { kind: 3, .. })
            ));
        }
    }

    #[test]
    fn global_set_supports_all_numeric_types_and_keeps_instances_isolated() {
        use WasmBoundaryValue::{F32Bits, F64Bits, I32, I64};
        for (ty, initializer, input, initial) in [
            (0x7f, vec![0x41, 0, 0x0b], I32(-99), I32(0)),
            (0x7e, vec![0x42, 0, 0x0b], I64(i64::MAX), I64(0)),
            (
                0x7d,
                vec![0x43, 0, 0, 0, 0, 0x0b],
                F32Bits(0x7fa1_2345),
                F32Bits(0),
            ),
            (
                0x7c,
                vec![0x44, 0, 0, 0, 0, 0, 0, 0, 0, 0x0b],
                F64Bits(0x7ff0_0000_0000_0042),
                F64Bits(0),
            ),
        ] {
            let bytes = module_with_globals(
                &[ty],
                &[ty],
                &[0x20, 0, 0x24, 0, 0x23, 0, 0x0b],
                None,
                None,
                Some(&global_section(ty, true, &initializer)),
            );
            let vm = parse(&bytes);
            let mut a = vm.instantiate().unwrap();
            let b = vm.instantiate().unwrap();
            assert_eq!(
                a.call_export("f", std::slice::from_ref(&input))
                    .unwrap()
                    .results
                    .as_slice(),
                std::slice::from_ref(&input)
            );
            assert_eq!(a.global_export("g"), Some(&input));
            assert_eq!(b.global_export("g"), Some(&initial));
            assert_eq!(vm.instantiate().unwrap().global_export("g"), Some(&initial));
        }
    }

    #[test]
    fn direct_calls_share_globals_and_replay_from_fresh_instances() {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        section(&mut bytes, 1, &[1, 0x60, 0, 1, 0x7f]);
        section(&mut bytes, 3, &[2, 0, 0]);
        section(&mut bytes, 6, &global_section(0x7f, true, &[0x41, 0, 0x0b]));
        section(&mut bytes, 7, &[2, 1, b'f', 0, 1, 1, b'g', 3, 0]);
        let increment = [0, 0x23, 0, 0x41, 1, 0x6a, 0x24, 0, 0x23, 0, 0x0b];
        let caller = [0, 0x10, 0, 0x10, 0, 0x6a, 0x0b];
        let mut bodies = vec![2];
        bodies.extend(leb(increment.len()));
        bodies.extend(increment);
        bodies.extend(leb(caller.len()));
        bodies.extend(caller);
        section(&mut bytes, 10, &bodies);
        let vm = parse(&bytes);
        let mut instance = vm.instantiate().unwrap();
        assert_eq!(
            instance.call_export("f", &[]).unwrap().results,
            [WasmBoundaryValue::I32(3)]
        );
        assert_eq!(
            instance.global_export("g"),
            Some(&WasmBoundaryValue::I32(2))
        );
        assert_eq!(
            instance.call_export("f", &[]).unwrap().results,
            [WasmBoundaryValue::I32(7)]
        );
        assert_eq!(
            instance.global_export("g"),
            Some(&WasmBoundaryValue::I32(4))
        );
        let first = vm.call_export("f", &[]).unwrap();
        assert_eq!(first.results, [WasmBoundaryValue::I32(3)]);
        assert_eq!(first.max_call_depth, 2);
        assert_eq!(first, vm.call_export("f", &[]).unwrap());
    }

    #[test]
    fn stack_pointer_global_composes_with_linear_memory() {
        let code = [
            0x23, 0, 0x41, 4, 0x6b, 0x24, 0, // reserve four stack bytes
            0x23, 0, 0x20, 0, 0x36, 2, 0, // store the argument
            0x23, 0, 0x28, 2, 0, // load the eventual return value
            0x23, 0, 0x41, 4, 0x6a, 0x24, 0, // restore stack pointer
            0x0b,
        ];
        let bytes = module_with_globals(
            &[0x7f],
            &[0x7f],
            &code,
            Some(&[1, 0, 1]),
            None,
            Some(&global_section(0x7f, true, &[0x41, 32, 0x0b])),
        );
        let vm = parse(&bytes);
        let mut instance = vm.instantiate().unwrap();
        for value in [42_i32, -99] {
            assert_eq!(
                instance
                    .call_export("f", &[WasmBoundaryValue::I32(value)])
                    .unwrap()
                    .results,
                [WasmBoundaryValue::I32(value)]
            );
            assert_eq!(
                instance.global_export("g"),
                Some(&WasmBoundaryValue::I32(32))
            );
            assert_eq!(
                &instance.memory_export("m").unwrap()[28..32],
                &value.to_le_bytes()
            );
        }
        assert!(
            vm.instantiate()
                .unwrap()
                .memory_export("m")
                .unwrap()
                .iter()
                .all(|byte| *byte == 0)
        );
    }

    #[test]
    fn immutable_global_assignment_is_rejected_in_dead_code_too() {
        for code in [vec![0x41, 7, 0x24, 0, 0x0b], vec![0x00, 0x24, 0, 0x0b]] {
            let bytes = module_with_globals(
                &[],
                &[],
                &code,
                None,
                None,
                Some(&global_section(0x7f, false, &[0x41, 0, 0x0b])),
            );
            assert!(matches!(
                WasmNumericVm::parse(&bytes, WasmNumericLimits::default()),
                Err(WasmNumericVmError::State(WasmStateError::ImmutableGlobal {
                    global_index: 0
                }))
            ));
        }
    }

    #[test]
    fn missing_global_indices_and_assignment_types_fail_validation() {
        let globals = global_section(0x7f, true, &[0x41, 0, 0x0b]);
        for code in [vec![0x00, 0x23, 1, 0x0b], vec![0x00, 0x24, 1, 0x0b]] {
            let bytes = module_with_globals(&[], &[], &code, None, None, Some(&globals));
            assert!(matches!(
                WasmNumericVm::parse(&bytes, WasmNumericLimits::default()),
                Err(WasmNumericVmError::State(WasmStateError::UnknownGlobal {
                    global_index: 1
                }))
            ));
        }
        let bytes = module_with_globals(
            &[],
            &[],
            &[0x42, 1, 0x24, 0, 0x0b],
            None,
            None,
            Some(&globals),
        );
        assert!(matches!(
            WasmNumericVm::parse(&bytes, WasmNumericLimits::default()),
            Err(WasmNumericVmError::TypeMismatch {
                expected: WasmValueType::I32,
                actual: WasmValueType::I64,
                ..
            })
        ));
        let bytes = module(&[], &[0x7f], &[0x23, 0, 0x0b], None, None);
        assert!(matches!(
            WasmNumericVm::parse(&bytes, WasmNumericLimits::default()),
            Err(WasmNumericVmError::State(WasmStateError::UnknownGlobal {
                global_index: 0
            }))
        ));
    }

    #[test]
    fn extended_global_initializers_apply_typed_wrapping_arithmetic() {
        use WasmBoundaryValue::{I32, I64};

        // The maximum signed value times two wraps to -2. Subtract four,
        // then add seven to exercise all three operators at each width.
        for (ty, literal, add, maximum, expected) in [
            (
                0x7f,
                0x41,
                0x6a,
                &[0xff, 0xff, 0xff, 0xff, 0x07][..],
                I32(1),
            ),
            (
                0x7e,
                0x42,
                0x7c,
                &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00][..],
                I64(1),
            ),
        ] {
            let mut expr = vec![literal];
            expr.extend_from_slice(maximum);
            expr.extend([
                literal,
                2,
                add + 2,
                literal,
                4,
                add + 1,
                literal,
                7,
                add,
                0x0b,
            ]);
            let globals = global_section(ty, false, &expr);
            let bytes =
                module_with_globals(&[], &[ty], &[0x23, 0, 0x0b], None, None, Some(&globals));
            assert_eq!(
                parse(&bytes).call_export("f", &[]).unwrap().results,
                [expected]
            );

            let limits = WasmNumericLimits {
                max_stack_values: 1,
                ..WasmNumericLimits::default()
            };
            assert!(matches!(
                WasmNumericVm::parse(&bytes, limits),
                Err(WasmNumericVmError::StackLimitExceeded { max: 1 })
            ));
            let limits = WasmNumericLimits {
                max_live_values: 1,
                ..WasmNumericLimits::default()
            };
            assert!(matches!(
                WasmNumericVm::parse(&bytes, limits),
                Err(WasmNumericVmError::LiveValueLimitExceeded { actual: 2, max: 1 })
            ));
        }
    }

    #[test]
    fn immutable_globals_supply_active_data_and_element_offsets() {
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        section(&mut bytes, 1, &[1, 0x60, 0, 1, 0x7f]);
        section(&mut bytes, 3, &[2, 0, 0]);
        section(&mut bytes, 4, &[1, 0x70, 0, 3]);
        section(&mut bytes, 5, &[1, 1, 1, 1]);
        // Globals hold 1 and (global[0] * 2).
        section(
            &mut bytes,
            6,
            &[
                2, 0x7f, 0, 0x41, 1, 0x0b, 0x7f, 0, 0x23, 0, 0x41, 2, 0x6c, 0x0b,
            ],
        );
        section(&mut bytes, 7, &[1, 1, b'f', 0, 1]);
        section(&mut bytes, 9, &[1, 0, 0x23, 1, 0x0b, 1, 0]);
        // f dispatches through table[global[1]] to the function that reads byte 4.
        section(
            &mut bytes,
            10,
            &[
                2, 7, 0, 0x41, 4, 0x2d, 0, 0, 0x0b, 7, 0, 0x23, 1, 0x11, 0, 0, 0x0b,
            ],
        );
        section(&mut bytes, 11, &[1, 0, 0x23, 1, 0x41, 2, 0x6a, 0x0b, 1, 42]);
        let vm = parse(&bytes);
        assert_eq!(
            vm.call_export("f", &[]).unwrap().results,
            [WasmBoundaryValue::I32(42)]
        );
    }

    #[test]
    fn invalid_global_initializers_are_never_published() {
        for globals in [
            vec![1, 0x7f, 2, 0x41, 0, 0x0b],                // invalid mutability
            vec![1, 0x7f, 0, 0x42, 0, 0x0b],                // mismatched numeric type
            vec![1, 0x7d, 0, 0x43, 0, 0x0b],                // truncated float payload
            vec![1, 0x7f, 0, 0x23, 0, 0x0b],                // no imported global source
            vec![1, 0x7f, 0, 0x41, 0, 0x41, 1, 0x6d, 0x0b], // division is not constant
            vec![1, 0x7f, 0, 0x41, 0, 0x41, 1, 0x0b],       // extra result
            vec![1, 0x7f, 0, 0x41, 0, 0x6a, 0x0b],          // missing operand
            vec![1, 0x7f, 0, 0x41, 0, 0x42, 1, 0x6a, 0x0b], // mixed operand types
            vec![2, 0x7f, 1, 0x41, 0, 0x0b, 0x7f, 0, 0x23, 0, 0x0b], // mutable source
            vec![1, 0x7f, 0, 0x41, 0],                      // no expression end
        ] {
            let bytes = module_with_globals(&[], &[], &[0x0b], None, None, Some(&globals));
            assert!(
                WasmNumericVm::parse(&bytes, WasmNumericLimits::default()).is_err(),
                "{globals:?}"
            );
        }
    }

    #[test]
    fn global_writes_survive_later_traps_but_not_pre_instruction_refusal() {
        let globals = global_section(0x7f, true, &[0x41, 0, 0x0b]);
        let bytes = module_with_globals(
            &[0x7f],
            &[],
            &[0x20, 0, 0x24, 0, 0x00, 0x0b],
            None,
            None,
            Some(&globals),
        );
        let vm = parse(&bytes);
        let mut instance = vm.instantiate().unwrap();
        assert!(matches!(
            instance.call_export("f", &[WasmBoundaryValue::I32(7)]),
            Err(WasmNumericVmError::Unreachable { .. })
        ));
        assert_eq!(
            instance.global_export("g"),
            Some(&WasmBoundaryValue::I32(7))
        );
        let vm = WasmNumericVm::parse(
            &bytes,
            WasmNumericLimits {
                max_instructions: 1,
                ..WasmNumericLimits::default()
            },
        )
        .unwrap();
        let mut instance = vm.instantiate().unwrap();
        assert!(matches!(
            instance.call_export("f", &[WasmBoundaryValue::I32(7)]),
            Err(WasmNumericVmError::InstructionBudgetExceeded { .. })
        ));
        assert_eq!(
            instance.global_export("g"),
            Some(&WasmBoundaryValue::I32(0))
        );
    }

    #[test]
    fn global_and_data_records_share_one_embedding_ceiling() {
        let globals = global_section(0x7f, true, &[0x41, 0, 0x0b]);
        let bytes = module_with_globals(&[], &[], &[0x0b], None, None, Some(&globals));
        assert!(matches!(
            WasmNumericVm::parse(
                &bytes,
                WasmNumericLimits {
                    max_state_entries: 0,
                    ..WasmNumericLimits::default()
                }
            ),
            Err(WasmNumericVmError::State(WasmStateError::LimitExceeded {
                actual: 1,
                max: 0,
                ..
            }))
        ));
        let bytes = module_with_globals(
            &[],
            &[],
            &[0x0b],
            Some(&[1, 0, 1]),
            Some(&data(&[(0, b"x")])),
            Some(&globals),
        );
        assert!(WasmNumericVm::parse(&bytes, WasmNumericLimits::default()).is_ok());
        assert!(matches!(
            WasmNumericVm::parse(
                &bytes,
                WasmNumericLimits {
                    max_state_entries: 1,
                    ..WasmNumericLimits::default()
                }
            ),
            Err(WasmNumericVmError::State(WasmStateError::LimitExceeded {
                actual: 2,
                max: 1,
                ..
            }))
        ));
        assert!(
            WasmNumericVm::parse(
                &bytes,
                WasmNumericLimits {
                    max_state_entries: 2,
                    ..WasmNumericLimits::default()
                }
            )
            .unwrap()
            .instantiate()
            .is_ok()
        );
    }

    #[test]
    fn global_exports_resolve_indices_and_reject_duplicate_names() {
        let build = |exports: &[u8]| {
            let mut bytes = b"\0asm\x01\0\0\0".to_vec();
            section(&mut bytes, 1, &[1, 0x60, 0, 1, 0x7e]);
            section(&mut bytes, 3, &[1, 0]);
            section(
                &mut bytes,
                6,
                &[2, 0x7f, 0, 0x41, 3, 0x0b, 0x7e, 1, 0x42, 9, 0x0b],
            );
            section(&mut bytes, 7, exports);
            section(&mut bytes, 10, &[1, 4, 0, 0x23, 1, 0x0b]);
            bytes
        };
        let vm = parse(&build(&[2, 1, b'f', 0, 0, 1, b'g', 3, 1]));
        let mut instance = vm.instantiate().unwrap();
        assert_eq!(
            instance.global_export("g"),
            Some(&WasmBoundaryValue::I64(9))
        );
        assert_eq!(
            instance.call_export("f", &[]).unwrap().results,
            [WasmBoundaryValue::I64(9)]
        );
        assert!(matches!(
            WasmNumericVm::parse(&build(&[1, 1, b'g', 3, 2]), WasmNumericLimits::default()),
            Err(WasmNumericVmError::State(WasmStateError::UnknownGlobal {
                global_index: 2
            }))
        ));
        for exports in [
            vec![2, 1, b'f', 0, 0, 1, b'f', 3, 0],
            vec![2, 1, b'g', 3, 0, 1, b'g', 3, 1],
        ] {
            assert!(matches!(
                WasmNumericVm::parse(&build(&exports), WasmNumericLimits::default()),
                Err(WasmNumericVmError::DuplicateExport { .. })
            ));
        }
    }
}
