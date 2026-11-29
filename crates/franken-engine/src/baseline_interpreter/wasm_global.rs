//! JS `WebAssembly` global backed by the native bounded [`WasmNumericVm`] (`g2vrp.20` / `ADR-0013`).
//!
//! Wires the existing deterministic numeric WebAssembly VM directly into the
//! ECMAScript global `WebAssembly` namespace with:
//! - `WebAssembly.validate(bytes)`
//! - `new WebAssembly.Module(bytes)` + `WebAssembly.Module.exports(m)` / `.imports(m)`
//! - `new WebAssembly.Instance(module[, importObject])` (callable numeric exports,
//!   exported linear `Memory` synchronized bidirectionally with JS `ArrayBuffer`,
//!   and exported `Global` handles)
//! - `WebAssembly.compile(bytes)` -> `Promise<WebAssembly.Module>`
//! - `WebAssembly.instantiate(bytesOrModule[, importObject])` -> `Promise<...>`
//! - `new WebAssembly.Memory({ initial, maximum })` (`.buffer`, `.grow(delta)`)
//! - `new WebAssembly.Global({ value, mutable }, initialValue)` (`.value`, `.valueOf()`)
//! - `WebAssembly.CompileError`, `WebAssembly.LinkError`, `WebAssembly.RuntimeError`
//!
//! Security & determinism invariants:
//! - Zero `unsafe_code`, zero third-party Wasm runtime bindings.
//! - Every Wasm instruction count charges `InterpreterCore::instructions_executed`
//!   under the interpreter's instruction budget.
//! - Memory allocations and linear-memory growth are bounded and accounted in
//!   `InterpreterCore`'s memory budget.
//! - Information-Flow Control (IFC) labels propagate across bytes -> Module ->
//!   Instance -> export arguments -> results, globals, and linear memory buffers
//!   (no taint laundering through WebAssembly execution).
//! - Unsatisfied imports fail closed with `WebAssembly.LinkError` (no ambient
//!   host authority).

use super::primitive_conversion::is_js_whitespace;
use super::*;
use crate::wasm_runtime_lane::numeric::{
    WasmNumericLimits, WasmNumericVm, WasmNumericVmError, WasmOwnedNumericInstance, WasmStateError,
};
use crate::wasm_runtime_lane::{WasmBoundaryValue, WasmValueType};

const WASM_PAGE_BYTES: usize = 65_536;
const WASM_MAX_PAGES: u32 = 65_536;
const WASM_MAX_TABLE_ELEMENTS: u32 = 100_000;
const WASM_HANDLE_BASE_BYTES: u64 = 128;

/// Constructors exposed on the `WebAssembly` global via `BuiltinFunctionKind::WebAssemblyConstructor`.
pub(super) const WASM_CONSTRUCTORS: [&str; 8] = [
    "Module",
    "Instance",
    "Memory",
    "Table",
    "Global",
    "CompileError",
    "LinkError",
    "RuntimeError",
];

#[derive(Debug, Clone, Default)]
pub(super) struct WasmPrototypes {
    pub(super) module: Option<ObjectId>,
    pub(super) instance: Option<ObjectId>,
    pub(super) memory: Option<ObjectId>,
    pub(super) table: Option<ObjectId>,
    pub(super) global: Option<ObjectId>,
    pub(super) compile_error: Option<ObjectId>,
    pub(super) link_error: Option<ObjectId>,
    pub(super) runtime_error: Option<ObjectId>,
}

#[derive(Debug, Clone)]
pub(super) struct WasmConstructors {
    pub(super) module: Value,
    pub(super) instance: Value,
    pub(super) memory: Value,
    pub(super) table: Value,
    pub(super) global: Value,
    pub(super) compile_error: Value,
    pub(super) link_error: Value,
    pub(super) runtime_error: Value,
}

impl WasmConstructors {
    fn get(&self, name: &str) -> Option<Value> {
        match name {
            "Module" => Some(self.module.clone()),
            "Instance" => Some(self.instance.clone()),
            "Memory" => Some(self.memory.clone()),
            "Table" => Some(self.table.clone()),
            "Global" => Some(self.global.clone()),
            "CompileError" => Some(self.compile_error.clone()),
            "LinkError" => Some(self.link_error.clone()),
            "RuntimeError" => Some(self.runtime_error.clone()),
            _ => None,
        }
    }

    fn bound_objects(&self) -> impl Iterator<Item = ObjectId> + '_ {
        [
            &self.module,
            &self.instance,
            &self.memory,
            &self.table,
            &self.global,
            &self.compile_error,
            &self.link_error,
            &self.runtime_error,
        ]
        .into_iter()
        .filter_map(|val| match val {
            Value::BuiltinFunction(builtin) => builtin.bound_object.map(ObjectId),
            _ => None,
        })
    }
}

#[derive(Debug, Clone)]
pub(super) struct WasmModuleRecord {
    vm: Arc<WasmNumericVm>,
    source_byte_len: usize,
    label: Label,
}

#[derive(Debug)]
pub(super) struct WasmInstanceRecord {
    instance: WasmOwnedNumericInstance,
    pub(super) module_object: ObjectId,
    pub(super) exports_object: ObjectId,
    pub(super) memory_export: Option<(String, ObjectId)>,
    pub(super) table_objects: Vec<ObjectId>,
    pub(super) global_objects: Vec<ObjectId>,
    label: Label,
}

#[derive(Debug, Clone)]
pub(super) enum WasmTableBacking {
    Standalone {
        element_is_externref: bool,
        max_len: u32,
        entries: Vec<Value>,
    },
    InstanceBacked {
        instance_object: ObjectId,
        export_name: String,
    },
}

#[derive(Debug, Clone)]
pub(super) struct WasmTableRecord {
    backing: WasmTableBacking,
    label: Label,
}

#[derive(Debug, Clone)]
pub(super) enum WasmMemoryBacking {
    Standalone {
        current_pages: u32,
        max_pages: u32,
        buffer_object: ObjectId,
    },
    InstanceBacked {
        instance_object: ObjectId,
        export_name: String,
        buffer_object: ObjectId,
    },
}

#[derive(Debug, Clone)]
pub(super) struct WasmMemoryRecord {
    backing: WasmMemoryBacking,
    label: Label,
}

#[derive(Debug, Clone)]
pub(super) enum WasmGlobalBacking {
    Standalone {
        value: WasmBoundaryValue,
        mutable: bool,
    },
    InstanceBacked {
        instance_object: ObjectId,
        export_name: String,
    },
}

#[derive(Debug, Clone)]
pub(super) struct WasmGlobalRecord {
    backing: WasmGlobalBacking,
    label: Label,
}

#[derive(Debug, Default)]
pub(super) struct WasmRuntimeState {
    pub(super) global_object: Option<ObjectId>,
    pub(super) prototypes: WasmPrototypes,
    pub(super) constructors: Option<WasmConstructors>,
    pub(super) modules: BTreeMap<ObjectId, WasmModuleRecord>,
    pub(super) instances: BTreeMap<ObjectId, WasmInstanceRecord>,
    pub(super) memories: BTreeMap<ObjectId, WasmMemoryRecord>,
    pub(super) tables: BTreeMap<ObjectId, WasmTableRecord>,
    pub(super) globals: BTreeMap<ObjectId, WasmGlobalRecord>,
}

impl WasmRuntimeState {
    pub(super) fn clear(&mut self) {
        self.global_object = None;
        self.prototypes = WasmPrototypes::default();
        self.constructors = None;
        self.modules.clear();
        self.instances.clear();
        self.memories.clear();
        self.tables.clear();
        self.globals.clear();
    }

    pub(super) fn gc_root_values(&self) -> impl Iterator<Item = &Value> {
        self.tables
            .values()
            .flat_map(|record| match &record.backing {
                WasmTableBacking::Standalone { entries, .. } => entries.as_slice().iter(),
                WasmTableBacking::InstanceBacked { .. } => [].iter(),
            })
    }

    pub(super) fn estimated_memory_bytes(&self) -> u64 {
        let module_bytes = self.modules.values().fold(0u64, |acc, record| {
            acc.saturating_add(record.source_byte_len as u64)
                .saturating_add(WASM_HANDLE_BASE_BYTES)
        });
        let instance_bytes = self.instances.values().fold(0u64, |acc, record| {
            acc.saturating_add(record.instance.estimated_memory_bytes())
                .saturating_add(WASM_HANDLE_BASE_BYTES)
        });
        let memory_bytes = (self.memories.len() as u64).saturating_mul(WASM_HANDLE_BASE_BYTES);
        let table_bytes = self.tables.values().fold(0u64, |acc, record| {
            let entries_bytes = match &record.backing {
                WasmTableBacking::Standalone { entries, .. } => {
                    (entries.len() as u64).saturating_mul(16)
                }
                WasmTableBacking::InstanceBacked { .. } => 0,
            };
            acc.saturating_add(entries_bytes)
                .saturating_add(WASM_HANDLE_BASE_BYTES)
        });
        let global_bytes = (self.globals.len() as u64).saturating_mul(WASM_HANDLE_BASE_BYTES);
        module_bytes
            .saturating_add(instance_bytes)
            .saturating_add(memory_bytes)
            .saturating_add(table_bytes)
            .saturating_add(global_bytes)
    }

    pub(super) fn gc_root_objects(&self) -> Vec<ObjectId> {
        let mut roots = Vec::new();
        for id in [
            self.global_object,
            self.prototypes.module,
            self.prototypes.instance,
            self.prototypes.memory,
            self.prototypes.table,
            self.prototypes.global,
            self.prototypes.compile_error,
            self.prototypes.link_error,
            self.prototypes.runtime_error,
        ]
        .into_iter()
        .flatten()
        {
            roots.push(id);
        }
        if let Some(constructors) = &self.constructors {
            roots.extend(constructors.bound_objects());
        }
        for &module_id in self.modules.keys() {
            roots.push(module_id);
        }
        for (&instance_id, record) in &self.instances {
            roots.push(instance_id);
            roots.push(record.module_object);
            roots.push(record.exports_object);
            if let Some((_, memory_obj)) = &record.memory_export {
                roots.push(*memory_obj);
            }
            roots.extend_from_slice(&record.table_objects);
            roots.extend_from_slice(&record.global_objects);
        }
        for (&memory_id, record) in &self.memories {
            roots.push(memory_id);
            match &record.backing {
                WasmMemoryBacking::Standalone { buffer_object, .. } => {
                    roots.push(*buffer_object);
                }
                WasmMemoryBacking::InstanceBacked {
                    instance_object,
                    buffer_object,
                    ..
                } => {
                    roots.push(*instance_object);
                    roots.push(*buffer_object);
                }
            }
        }
        for (&table_id, record) in &self.tables {
            roots.push(table_id);
            if let WasmTableBacking::InstanceBacked {
                instance_object, ..
            } = &record.backing
            {
                roots.push(*instance_object);
            }
        }
        for (&global_id, record) in &self.globals {
            roots.push(global_id);
            if let WasmGlobalBacking::InstanceBacked {
                instance_object, ..
            } = &record.backing
            {
                roots.push(*instance_object);
            }
        }
        roots
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WasmErrorKind {
    Compile,
    Link,
    Runtime,
}

impl WasmErrorKind {
    const fn name(self) -> &'static str {
        match self {
            Self::Compile => "CompileError",
            Self::Link => "LinkError",
            Self::Runtime => "RuntimeError",
        }
    }
}

impl BuiltinFunction {
    pub(super) fn wasm_method(specifier: &str) -> Self {
        Self {
            kind: BuiltinFunctionKind::WebAssemblyMethod,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(specifier),
            iterator_handle: None,
            bound_object: None,
        }
    }

    pub(super) fn wasm_constructor(name: &str, property_object: ObjectId) -> Self {
        Self {
            kind: BuiltinFunctionKind::WebAssemblyConstructor,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(name),
            iterator_handle: None,
            bound_object: Some(property_object.0),
        }
    }

    pub(super) fn wasm_export_call(export_name: &str, instance_object: ObjectId) -> Self {
        Self {
            kind: BuiltinFunctionKind::WebAssemblyExportCall,
            module_specifier: BuiltinModuleSpecifier::from_nonempty(export_name),
            iterator_handle: None,
            bound_object: Some(instance_object.0),
        }
    }

    pub(super) fn wasm_export_call_by_index(
        function_index: u32,
        instance_object: ObjectId,
    ) -> Self {
        let spec = format!("#fn:{function_index}");
        Self::wasm_export_call(&spec, instance_object)
    }
}

pub(super) fn wasm_method_display_name(specifier: Option<&str>) -> &'static str {
    match specifier {
        Some("validate") => "validate",
        Some("compile") => "compile",
        Some("instantiate") => "instantiate",
        Some("Module.exports") => "exports",
        Some("Module.imports") => "imports",
        Some("Memory.prototype.buffer") => "get buffer",
        Some("Memory.prototype.grow") => "grow",
        Some("Table.prototype.length") => "get length",
        Some("Table.prototype.get") => "get",
        Some("Table.prototype.set") => "set",
        Some("Table.prototype.grow") => "grow",
        Some("Global.prototype.getValue") => "get value",
        Some("Global.prototype.setValue") => "set value",
        Some("Global.prototype.valueOf") => "valueOf",
        _ => "",
    }
}

pub(super) fn wasm_constructor_display_name(specifier: Option<&str>) -> &'static str {
    WASM_CONSTRUCTORS
        .iter()
        .copied()
        .find(|name| specifier == Some(*name))
        .unwrap_or("WebAssembly")
}

pub(super) fn wasm_method_home_object(specifier: Option<&str>) -> &'static str {
    match specifier {
        Some("Module.exports" | "Module.imports") => "WebAssembly.Module",
        Some("Memory.prototype.buffer" | "Memory.prototype.grow") => "WebAssembly.Memory.prototype",
        Some(
            "Table.prototype.length"
            | "Table.prototype.get"
            | "Table.prototype.set"
            | "Table.prototype.grow",
        ) => "WebAssembly.Table.prototype",
        Some(
            "Global.prototype.getValue" | "Global.prototype.setValue" | "Global.prototype.valueOf",
        ) => "WebAssembly.Global.prototype",
        _ => "WebAssembly",
    }
}

fn bigint_string_to_i64_wrapping(input: &str) -> Option<i64> {
    let trimmed = input.trim_matches(is_js_whitespace);
    if trimmed.is_empty() {
        return Some(0);
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        if hex.is_empty() {
            return None;
        }
        let mut acc: u64 = 0;
        for byte in hex.bytes() {
            let digit = match byte {
                b'0'..=b'9' => u64::from(byte - b'0'),
                b'a'..=b'f' => u64::from(byte - b'a' + 10),
                b'A'..=b'F' => u64::from(byte - b'A' + 10),
                _ => return None,
            };
            acc = acc.wrapping_mul(16).wrapping_add(digit);
        }
        return Some(acc as i64);
    }
    if let Some(oct) = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
    {
        if oct.is_empty() {
            return None;
        }
        let mut acc: u64 = 0;
        for byte in oct.bytes() {
            if !(b'0'..=b'7').contains(&byte) {
                return None;
            }
            acc = acc.wrapping_mul(8).wrapping_add(u64::from(byte - b'0'));
        }
        return Some(acc as i64);
    }
    if let Some(bin) = trimmed
        .strip_prefix("0b")
        .or_else(|| trimmed.strip_prefix("0B"))
    {
        if bin.is_empty() {
            return None;
        }
        let mut acc: u64 = 0;
        for byte in bin.bytes() {
            if byte != b'0' && byte != b'1' {
                return None;
            }
            acc = acc.wrapping_mul(2).wrapping_add(u64::from(byte - b'0'));
        }
        return Some(acc as i64);
    }
    let (negative, rest) = if let Some(stripped) = trimmed.strip_prefix('-') {
        (true, stripped)
    } else if let Some(stripped) = trimmed.strip_prefix('+') {
        (false, stripped)
    } else {
        (false, trimmed)
    };
    if rest.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for byte in rest.bytes() {
        if !byte.is_ascii_digit() {
            return None;
        }
        acc = acc.wrapping_mul(10).wrapping_add(u64::from(byte - b'0'));
    }
    let bits = if negative { acc.wrapping_neg() } else { acc };
    Some(bits as i64)
}

fn wasm_value_type_from_str(name: &str) -> Option<WasmValueType> {
    match name {
        "i32" => Some(WasmValueType::I32),
        "i64" => Some(WasmValueType::I64),
        "f32" => Some(WasmValueType::F32),
        "f64" => Some(WasmValueType::F64),
        _ => None,
    }
}

fn classify_wasm_error(error: &WasmNumericVmError) -> WasmErrorKind {
    match error {
        WasmNumericVmError::InvalidModule { .. }
        | WasmNumericVmError::ModuleTooLarge { .. }
        | WasmNumericVmError::UnsupportedSection { .. }
        | WasmNumericVmError::UnsupportedImportKind { .. }
        | WasmNumericVmError::UnsupportedValueType { .. }
        | WasmNumericVmError::DuplicateExport { .. }
        | WasmNumericVmError::TypeLimitExceeded { .. }
        | WasmNumericVmError::FunctionLimitExceeded { .. }
        | WasmNumericVmError::ExportLimitExceeded { .. }
        | WasmNumericVmError::LocalLimitExceeded { .. }
        | WasmNumericVmError::ControlDepthExceeded { .. }
        | WasmNumericVmError::UnsupportedOpcode { .. }
        | WasmNumericVmError::InvalidLocal { .. }
        | WasmNumericVmError::StackUnderflow { .. }
        | WasmNumericVmError::ResultStackMismatch { .. }
        | WasmNumericVmError::TypeMismatch { .. }
        | WasmNumericVmError::UnknownFunction { .. } => WasmErrorKind::Compile,
        WasmNumericVmError::ImportedFunctionUnsupported { .. }
        | WasmNumericVmError::UnknownExport { .. }
        | WasmNumericVmError::ExportIsNotFunction { .. }
        | WasmNumericVmError::ArityMismatch { .. } => WasmErrorKind::Link,
        WasmNumericVmError::InstructionBudgetExceeded { .. }
        | WasmNumericVmError::CallDepthExceeded { .. }
        | WasmNumericVmError::StackLimitExceeded { .. }
        | WasmNumericVmError::LiveValueLimitExceeded { .. }
        | WasmNumericVmError::IntegerDivideByZero { .. }
        | WasmNumericVmError::IntegerOverflow { .. }
        | WasmNumericVmError::Unreachable { .. } => WasmErrorKind::Runtime,
        WasmNumericVmError::State(state_err) => match state_err {
            WasmStateError::DataSegmentOutOfBounds { .. }
            | WasmStateError::ElementSegmentOutOfBounds { .. }
            | WasmStateError::ElementSourceOutOfBounds { .. }
            | WasmStateError::MemoryOutOfBounds { .. }
            | WasmStateError::TableElementOutOfBounds { .. }
            | WasmStateError::UninitializedTableElement { .. }
            | WasmStateError::IndirectCallTypeMismatch { .. }
            | WasmStateError::LimitExceeded { .. }
            | WasmStateError::AllocationFailed { .. }
            | WasmStateError::Host(_) => WasmErrorKind::Runtime,
            WasmStateError::UnknownDataSegment { .. }
            | WasmStateError::DataSourceOutOfBounds { .. }
            | WasmStateError::UnknownGlobal { .. }
            | WasmStateError::ImmutableGlobal { .. }
            | WasmStateError::UnknownTable { .. } => WasmErrorKind::Compile,
        },
    }
}

impl InterpreterCore {
    pub(super) fn wasm_runtime_memory_bytes(&self) -> u64 {
        self.wasm_runtime.estimated_memory_bytes()
    }

    fn wasm_limits_for_config(&self) -> WasmNumericLimits {
        let mut limits = WasmNumericLimits::default();
        let remaining_instructions = self
            .config
            .instruction_budget
            .saturating_sub(self.instructions_executed);
        limits.max_instructions = remaining_instructions.max(1);
        let max_pages_from_mem = (self.config.max_total_memory_bytes / (WASM_PAGE_BYTES as u64))
            .min(u64::from(limits.max_memory_pages)) as u32;
        limits.max_memory_pages = max_pages_from_mem.max(1);
        limits.max_module_bytes = limits
            .max_module_bytes
            .min(usize::try_from(self.config.max_total_memory_bytes).unwrap_or(usize::MAX));
        limits
    }

    fn set_wasm_to_string_tag(
        &mut self,
        object: ObjectId,
        tag: &str,
    ) -> Result<(), InterpreterError> {
        let key = RuntimePropertyKey::Symbol(WellKnownSymbol::ToStringTag.id());
        self.set_object_runtime_property(object, key.clone(), Value::str(tag))?;
        self.set_own_property_attributes(
            object,
            &key,
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: true,
            },
        )
    }

    fn alloc_wasm_error_prototype(&mut self, name: &str) -> Result<ObjectId, InterpreterError> {
        let error_proto = self.ensure_builtin_prototype("Error")?;
        let proto = self.alloc_object_with_prototype(Some(error_proto))?;
        self.set_object_property(proto, "name".to_string(), Value::str(name))?;
        self.set_object_property(proto, "message".to_string(), Value::str(""))?;
        self.mark_builtin_members_non_enumerable(proto)?;
        Ok(proto)
    }

    fn alloc_wasm_error_constructor(
        &mut self,
        name: &str,
        proto: ObjectId,
    ) -> Result<Value, InterpreterError> {
        let props = self.alloc_object_with_properties(&[
            ("length", Value::Int(1)),
            ("name", Value::str(name)),
            ("prototype", Value::Object(proto)),
        ])?;
        self.mark_builtin_members_non_enumerable(props)?;
        self.mark_materialized_constructor_name_and_length(props)?;
        self.set_own_property_attributes(
            props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;
        let ctor = Value::BuiltinFunction(BuiltinFunction::wasm_constructor(name, props));
        self.set_object_property(proto, "constructor".to_string(), ctor.clone())?;
        self.set_own_property_attributes(
            proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;
        Ok(ctor)
    }

    /// Allocate the lightweight `WebAssembly` namespace shell (1 heap object,
    /// matching `Intl`) so `globalThis.WebAssembly` is a plain data property
    /// and `globalThis` keeps its verified plain `ShapeId` for Compact Tier-I
    /// `GlobalName` inline caches. Constructors and prototypes materialize
    /// lazily on first access.
    pub(super) fn alloc_webassembly_shell(&mut self) -> Result<ObjectId, InterpreterError> {
        let wasm = self.alloc_object_with_properties(&[
            (
                "validate",
                Value::BuiltinFunction(BuiltinFunction::wasm_method("validate")),
            ),
            (
                "compile",
                Value::BuiltinFunction(BuiltinFunction::wasm_method("compile")),
            ),
            (
                "instantiate",
                Value::BuiltinFunction(BuiltinFunction::wasm_method("instantiate")),
            ),
        ])?;
        self.mark_builtin_members_non_enumerable(wasm)?;
        for ctor_name in WASM_CONSTRUCTORS {
            let get_spec = format!("WebAssembly.get:{ctor_name}");
            let set_spec = format!("WebAssembly.set:{ctor_name}");
            let _ = self.define_own_property_from_descriptor(
                wasm,
                RuntimePropertyKey::String(JsString::from(ctor_name)),
                PropertyDescriptorFields {
                    get: Some(Value::BuiltinFunction(BuiltinFunction::wasm_method(
                        &get_spec,
                    ))),
                    set: Some(Value::BuiltinFunction(BuiltinFunction::wasm_method(
                        &set_spec,
                    ))),
                    enumerable: Some(false),
                    configurable: Some(true),
                    ..PropertyDescriptorFields::default()
                },
            )?;
        }
        self.set_wasm_to_string_tag(wasm, "WebAssembly")?;
        self.wasm_runtime.global_object = Some(wasm);
        Ok(wasm)
    }

    /// Lazily materialize the `WebAssembly` prototypes and constructors and
    /// replace any remaining lazy constructor accessors on `target_wasm` with
    /// standard non-enumerable writable data properties.
    fn materialize_webassembly_constructors(
        &mut self,
        target_wasm: Option<ObjectId>,
    ) -> Result<(), InterpreterError> {
        if self.wasm_runtime.prototypes.module.is_some() {
            return Ok(());
        }
        let object_proto = self.ensure_builtin_prototype("Object")?;

        let module_proto = self.alloc_object_with_prototype(Some(object_proto))?;
        self.set_wasm_to_string_tag(module_proto, "WebAssembly.Module")?;

        let instance_proto = self.alloc_object_with_prototype(Some(object_proto))?;
        self.set_wasm_to_string_tag(instance_proto, "WebAssembly.Instance")?;

        let memory_proto = self.alloc_object_with_prototype(Some(object_proto))?;
        self.set_wasm_to_string_tag(memory_proto, "WebAssembly.Memory")?;
        self.set_object_property(
            memory_proto,
            "grow".to_string(),
            Value::BuiltinFunction(BuiltinFunction::wasm_method("Memory.prototype.grow")),
        )?;
        self.mark_builtin_members_non_enumerable(memory_proto)?;
        let _ = self.define_own_property_from_descriptor(
            memory_proto,
            RuntimePropertyKey::String(JsString::from("buffer")),
            PropertyDescriptorFields {
                get: Some(Value::BuiltinFunction(BuiltinFunction::wasm_method(
                    "Memory.prototype.buffer",
                ))),
                enumerable: Some(true),
                configurable: Some(true),
                ..PropertyDescriptorFields::default()
            },
        )?;

        let table_proto = self.alloc_object_with_prototype(Some(object_proto))?;
        self.set_wasm_to_string_tag(table_proto, "WebAssembly.Table")?;
        for (method_name, spec) in [
            ("get", "Table.prototype.get"),
            ("set", "Table.prototype.set"),
            ("grow", "Table.prototype.grow"),
        ] {
            self.set_object_property(
                table_proto,
                method_name.to_string(),
                Value::BuiltinFunction(BuiltinFunction::wasm_method(spec)),
            )?;
        }
        self.mark_builtin_members_non_enumerable(table_proto)?;
        let _ = self.define_own_property_from_descriptor(
            table_proto,
            RuntimePropertyKey::String(JsString::from("length")),
            PropertyDescriptorFields {
                get: Some(Value::BuiltinFunction(BuiltinFunction::wasm_method(
                    "Table.prototype.length",
                ))),
                enumerable: Some(true),
                configurable: Some(true),
                ..PropertyDescriptorFields::default()
            },
        )?;

        let global_proto = self.alloc_object_with_prototype(Some(object_proto))?;
        self.set_wasm_to_string_tag(global_proto, "WebAssembly.Global")?;
        self.set_object_property(
            global_proto,
            "valueOf".to_string(),
            Value::BuiltinFunction(BuiltinFunction::wasm_method("Global.prototype.valueOf")),
        )?;
        self.mark_builtin_members_non_enumerable(global_proto)?;
        let _ = self.define_own_property_from_descriptor(
            global_proto,
            RuntimePropertyKey::String(JsString::from("value")),
            PropertyDescriptorFields {
                get: Some(Value::BuiltinFunction(BuiltinFunction::wasm_method(
                    "Global.prototype.getValue",
                ))),
                set: Some(Value::BuiltinFunction(BuiltinFunction::wasm_method(
                    "Global.prototype.setValue",
                ))),
                enumerable: Some(true),
                configurable: Some(true),
                ..PropertyDescriptorFields::default()
            },
        )?;

        let compile_error_proto = self.alloc_wasm_error_prototype("CompileError")?;
        let link_error_proto = self.alloc_wasm_error_prototype("LinkError")?;
        let runtime_error_proto = self.alloc_wasm_error_prototype("RuntimeError")?;

        self.wasm_runtime.prototypes = WasmPrototypes {
            module: Some(module_proto),
            instance: Some(instance_proto),
            memory: Some(memory_proto),
            table: Some(table_proto),
            global: Some(global_proto),
            compile_error: Some(compile_error_proto),
            link_error: Some(link_error_proto),
            runtime_error: Some(runtime_error_proto),
        };

        let module_props = self.alloc_object_with_properties(&[
            ("length", Value::Int(1)),
            ("name", Value::str("Module")),
            ("prototype", Value::Object(module_proto)),
            (
                "exports",
                Value::BuiltinFunction(BuiltinFunction::wasm_method("Module.exports")),
            ),
            (
                "imports",
                Value::BuiltinFunction(BuiltinFunction::wasm_method("Module.imports")),
            ),
        ])?;
        self.mark_builtin_members_non_enumerable(module_props)?;
        self.mark_materialized_constructor_name_and_length(module_props)?;
        self.set_own_property_attributes(
            module_props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;
        let module_ctor =
            Value::BuiltinFunction(BuiltinFunction::wasm_constructor("Module", module_props));
        self.set_object_property(module_proto, "constructor".to_string(), module_ctor.clone())?;
        self.set_own_property_attributes(
            module_proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;

        let instance_props = self.alloc_object_with_properties(&[
            ("length", Value::Int(1)),
            ("name", Value::str("Instance")),
            ("prototype", Value::Object(instance_proto)),
        ])?;
        self.mark_builtin_members_non_enumerable(instance_props)?;
        self.mark_materialized_constructor_name_and_length(instance_props)?;
        self.set_own_property_attributes(
            instance_props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;
        let instance_ctor = Value::BuiltinFunction(BuiltinFunction::wasm_constructor(
            "Instance",
            instance_props,
        ));
        self.set_object_property(
            instance_proto,
            "constructor".to_string(),
            instance_ctor.clone(),
        )?;
        self.set_own_property_attributes(
            instance_proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;

        let memory_props = self.alloc_object_with_properties(&[
            ("length", Value::Int(1)),
            ("name", Value::str("Memory")),
            ("prototype", Value::Object(memory_proto)),
        ])?;
        self.mark_builtin_members_non_enumerable(memory_props)?;
        self.mark_materialized_constructor_name_and_length(memory_props)?;
        self.set_own_property_attributes(
            memory_props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;
        let memory_ctor =
            Value::BuiltinFunction(BuiltinFunction::wasm_constructor("Memory", memory_props));
        self.set_object_property(memory_proto, "constructor".to_string(), memory_ctor.clone())?;
        self.set_own_property_attributes(
            memory_proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;

        let table_props = self.alloc_object_with_properties(&[
            ("length", Value::Int(1)),
            ("name", Value::str("Table")),
            ("prototype", Value::Object(table_proto)),
        ])?;
        self.mark_builtin_members_non_enumerable(table_props)?;
        self.mark_materialized_constructor_name_and_length(table_props)?;
        self.set_own_property_attributes(
            table_props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;
        let table_ctor =
            Value::BuiltinFunction(BuiltinFunction::wasm_constructor("Table", table_props));
        self.set_object_property(table_proto, "constructor".to_string(), table_ctor.clone())?;
        self.set_own_property_attributes(
            table_proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;

        let global_props = self.alloc_object_with_properties(&[
            ("length", Value::Int(1)),
            ("name", Value::str("Global")),
            ("prototype", Value::Object(global_proto)),
        ])?;
        self.mark_builtin_members_non_enumerable(global_props)?;
        self.mark_materialized_constructor_name_and_length(global_props)?;
        self.set_own_property_attributes(
            global_props,
            &RuntimePropertyKey::String(JsString::from("prototype")),
            PropertyAttributes {
                writable: false,
                enumerable: false,
                configurable: false,
            },
        )?;
        let global_ctor =
            Value::BuiltinFunction(BuiltinFunction::wasm_constructor("Global", global_props));
        self.set_object_property(global_proto, "constructor".to_string(), global_ctor.clone())?;
        self.set_own_property_attributes(
            global_proto,
            &RuntimePropertyKey::String(JsString::from("constructor")),
            NON_ENUMERABLE_DATA_ATTRIBUTES,
        )?;

        let compile_error_ctor =
            self.alloc_wasm_error_constructor("CompileError", compile_error_proto)?;
        let link_error_ctor = self.alloc_wasm_error_constructor("LinkError", link_error_proto)?;
        let runtime_error_ctor =
            self.alloc_wasm_error_constructor("RuntimeError", runtime_error_proto)?;

        self.wasm_runtime.constructors = Some(WasmConstructors {
            module: module_ctor.clone(),
            instance: instance_ctor.clone(),
            memory: memory_ctor.clone(),
            table: table_ctor.clone(),
            global: global_ctor.clone(),
            compile_error: compile_error_ctor.clone(),
            link_error: link_error_ctor.clone(),
            runtime_error: runtime_error_ctor.clone(),
        });

        let wasm_global = target_wasm.or(self.wasm_runtime.global_object);
        if let Some(target_wasm) = wasm_global {
            for (name, ctor_val) in [
                ("Module", module_ctor),
                ("Instance", instance_ctor),
                ("Memory", memory_ctor),
                ("Table", table_ctor),
                ("Global", global_ctor),
                ("CompileError", compile_error_ctor),
                ("LinkError", link_error_ctor),
                ("RuntimeError", runtime_error_ctor),
            ] {
                let key = RuntimePropertyKey::String(JsString::from(name));
                let is_still_lazy = self
                    .heap
                    .get(target_wasm.0 as usize)
                    .and_then(|o| o.own_runtime_property_value(&key))
                    .is_some_and(|v| matches!(v, Value::Accessor { .. }));
                if is_still_lazy {
                    let _ = self.define_own_property_from_descriptor(
                        target_wasm,
                        key,
                        PropertyDescriptorFields {
                            value: Some(ctor_val),
                            writable: Some(true),
                            enumerable: Some(false),
                            configurable: Some(true),
                            ..PropertyDescriptorFields::default()
                        },
                    )?;
                }
            }
        }
        Ok(())
    }

    fn alloc_wasm_error_object(
        &mut self,
        kind: WasmErrorKind,
        message: String,
        prototype_override: Option<ObjectId>,
    ) -> Result<ObjectId, InterpreterError> {
        let prototype = match prototype_override {
            Some(proto) => proto,
            None => match kind {
                WasmErrorKind::Compile => self.wasm_runtime.prototypes.compile_error,
                WasmErrorKind::Link => self.wasm_runtime.prototypes.link_error,
                WasmErrorKind::Runtime => self.wasm_runtime.prototypes.runtime_error,
            }
            .unwrap_or(self.ensure_builtin_prototype("Error")?),
        };
        let error_id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error_id, kind.name(), message)?;
        Ok(error_id)
    }

    fn throw_wasm_error(
        &mut self,
        kind: WasmErrorKind,
        message: String,
        label: Label,
    ) -> InterpreterError {
        let error_id = match self.alloc_wasm_error_object(kind, message, None) {
            Ok(id) => id,
            Err(error) => return error,
        };
        if label != Label::Public {
            let _ = self.join_object_mutation_label(error_id, &label);
        }
        let thrown = Value::Object(error_id);
        self.pending_exception = Some(thrown.clone());
        self.pending_exception_label = label;
        InterpreterError::UncaughtException {
            value: self.uncaught_exception_description(&thrown),
        }
    }

    fn wasm_error_to_rejection_value(
        &mut self,
        error: InterpreterError,
        label: &Label,
    ) -> Result<(Value, Label), InterpreterError> {
        if let Some(thrown) = self.pending_exception.take() {
            let exc_label = std::mem::replace(&mut self.pending_exception_label, Label::Public);
            let combined_label = label.join(&exc_label);
            if combined_label != Label::Public
                && let Value::Object(error_id) = &thrown
            {
                self.join_object_mutation_label(*error_id, &combined_label)?;
            }
            return Ok((thrown, combined_label));
        }
        let (name, msg) = match error {
            InterpreterError::TypeError { expected, got } => {
                ("TypeError", format!("expected {expected}, got {got}"))
            }
            InterpreterError::RangeError { message } => ("RangeError", message),
            InterpreterError::BudgetExhausted { .. }
            | InterpreterError::MemoryBudgetExceeded { .. } => return Err(error),
            other => ("Error", other.to_string()),
        };
        let prototype = self.ensure_builtin_prototype(name)?;
        let error_id = self.alloc_object_with_prototype(Some(prototype))?;
        self.initialize_error_like_object(error_id, name, msg)?;
        if *label != Label::Public {
            self.join_object_mutation_label(error_id, label)?;
        }
        Ok((Value::Object(error_id), label.clone()))
    }

    fn charge_wasm_instructions(&mut self, count: u64) -> Result<(), InterpreterError> {
        self.instructions_executed = self.instructions_executed.saturating_add(count);
        if self.instructions_executed > self.config.instruction_budget {
            return Err(InterpreterError::BudgetExhausted {
                executed: self.instructions_executed,
                budget: self.config.instruction_budget,
            });
        }
        Ok(())
    }

    fn observe_and_retain_wasm_label(&mut self, label: &mut Label) -> Result<(), InterpreterError> {
        if let Some(pending) = &self.pending_hostcall_result_label {
            *label = label.join(pending);
        }
        if *label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(label.clone()))?;
        }
        Ok(())
    }

    fn wasm_observe_input_label(&self, value: &Value) -> Label {
        let mut label = self
            .active_execution_context_label()
            .cloned()
            .unwrap_or(Label::Public);
        if let Value::Object(id) = value {
            if let Some(mutation_label) = self.object_mutation_labels.get(id) {
                label = label.join(mutation_label);
            }
            if let Some(storage_label) = self.binary_storage_label_ref(*id) {
                label = label.join(storage_label);
            }
            if let Some(backing) = self.heap.get(id.0 as usize).and_then(|object| {
                object
                    .typed_array
                    .as_deref()
                    .map(|view| view.buffer)
                    .or_else(|| object.data_view.as_deref().map(|view| view.buffer))
            }) {
                if let Some(mutation_label) = self.object_mutation_labels.get(&backing) {
                    label = label.join(mutation_label);
                }
                if let Some(storage_label) = self.binary_storage_label_ref(backing) {
                    label = label.join(storage_label);
                }
            }
        } else if let Value::BuiltinFunction(bf) = value
            && bf.kind == BuiltinFunctionKind::WebAssemblyExportCall
            && let Some(bound) = bf.bound_object
        {
            let inst_id = ObjectId(bound);
            if let Some(inst) = self.wasm_runtime.instances.get(&inst_id) {
                label = label.join(&inst.label);
            }
            if let Some(mutation_label) = self.object_mutation_labels.get(&inst_id) {
                label = label.join(mutation_label);
            }
        }
        label
    }

    fn extract_wasm_buffer_source(
        &self,
        value: &Value,
        api: &str,
    ) -> Result<(Vec<u8>, Label), InterpreterError> {
        let is_buffer_source = matches!(value, Value::Object(id) if self.heap.get(id.0 as usize).is_some_and(|obj| {
            obj.array_buffer.is_some() || obj.typed_array.is_some() || obj.data_view.is_some()
        }));
        if !is_buffer_source {
            return Err(InterpreterError::TypeError {
                expected: format!("BufferSource (ArrayBuffer or ArrayBufferView) for {api}"),
                got: value.type_name().to_string(),
            });
        }
        let bytes = self.text_codec_input_bytes(value)?;
        let label = self.wasm_observe_input_label(value);
        Ok((bytes, label))
    }

    fn wasm_to_int32(
        &mut self,
        module: &Ir3Module,
        value: &Value,
    ) -> Result<i32, InterpreterError> {
        let num = self.conversion_to_number(Some(module), value.clone(), false)?;
        if !num.is_finite() || num == 0.0 {
            return Ok(0);
        }
        let int_val = num.trunc().rem_euclid(4_294_967_296.0);
        let u32_val = int_val as u32;
        Ok(u32_val as i32)
    }

    fn wasm_to_number(
        &mut self,
        module: &Ir3Module,
        value: &Value,
    ) -> Result<f64, InterpreterError> {
        self.conversion_to_number(Some(module), value.clone(), false)
    }

    fn wasm_to_enforce_range_u32(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        api: &str,
    ) -> Result<u32, InterpreterError> {
        let num = self.wasm_to_number(module, value)?;
        if !num.is_finite() {
            return Err(InterpreterError::TypeError {
                expected: format!("finite unsigned integer for {api}"),
                got: num.to_string(),
            });
        }
        let trunc = num.trunc();
        if trunc < 0.0 || trunc > f64::from(u32::MAX) {
            return Err(InterpreterError::TypeError {
                expected: format!("non-negative u32 for {api}"),
                got: trunc.to_string(),
            });
        }
        Ok(trunc as u32)
    }

    fn wasm_to_bigint_i64(
        &mut self,
        module: &Ir3Module,
        value: &Value,
    ) -> Result<i64, InterpreterError> {
        let primitive = self.coerce_runtime_primitive(Some(module), value.clone(), false)?;
        match primitive {
            Value::BigInt(digits) => {
                bigint_string_to_i64_wrapping(&digits).ok_or_else(|| InterpreterError::TypeError {
                    expected: "BigInt for wasm i64".to_string(),
                    got: digits.to_string(),
                })
            }
            Value::Bool(b) => Ok(if b { 1 } else { 0 }),
            Value::Str(text) => {
                let utf8 = text.as_utf8_projection();
                bigint_string_to_i64_wrapping(utf8).ok_or_else(|| InterpreterError::TypeError {
                    expected: "BigInt-parseable string for wasm i64".to_string(),
                    got: utf8.to_owned(),
                })
            }
            other => Err(InterpreterError::TypeError {
                expected: "BigInt for wasm i64 parameter".to_string(),
                got: other.type_name().to_string(),
            }),
        }
    }

    fn js_value_to_wasm(
        &mut self,
        module: &Ir3Module,
        value: &Value,
        ty: WasmValueType,
    ) -> Result<WasmBoundaryValue, InterpreterError> {
        match ty {
            WasmValueType::I32 => Ok(WasmBoundaryValue::I32(self.wasm_to_int32(module, value)?)),
            WasmValueType::I64 => Ok(WasmBoundaryValue::I64(
                self.wasm_to_bigint_i64(module, value)?,
            )),
            WasmValueType::F32 => {
                let n = self.wasm_to_number(module, value)?;
                Ok(WasmBoundaryValue::F32Bits((n as f32).to_bits()))
            }
            WasmValueType::F64 => {
                let n = self.wasm_to_number(module, value)?;
                Ok(WasmBoundaryValue::F64Bits(n.to_bits()))
            }
        }
    }

    fn wasm_value_to_js(value: &WasmBoundaryValue) -> Value {
        match value {
            WasmBoundaryValue::I32(v) => Value::Int(i64::from(*v)),
            WasmBoundaryValue::I64(v) => Value::BigInt(Arc::from(v.to_string().as_str())),
            WasmBoundaryValue::F32Bits(bits) => {
                js_number_to_value(f64::from(f32::from_bits(*bits)))
            }
            WasmBoundaryValue::F64Bits(bits) => js_number_to_value(f64::from_bits(*bits)),
        }
    }

    fn compile_wasm_module_object(
        &mut self,
        bytes_val: &Value,
        extra_label: &Label,
        prototype_override: Option<ObjectId>,
    ) -> Result<(ObjectId, Label), InterpreterError> {
        let (bytes, input_label) =
            self.extract_wasm_buffer_source(bytes_val, "WebAssembly.Module")?;
        let label = input_label.join(extra_label);
        let limits = self.wasm_limits_for_config();
        let vm = match WasmNumericVm::parse(&bytes, limits) {
            Ok(vm) => Arc::new(vm),
            Err(error) => {
                let kind = classify_wasm_error(&error);
                return Err(self.throw_wasm_error(kind, error.to_string(), label));
            }
        };
        let proto = prototype_override
            .or(self.wasm_runtime.prototypes.module)
            .unwrap_or(self.ensure_builtin_prototype("Object")?);
        let module_obj = self.alloc_object_with_prototype(Some(proto))?;
        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.modules.insert(
            module_obj,
            WasmModuleRecord {
                vm,
                source_byte_len: bytes.len(),
                label: label.clone(),
            },
        );
        let next_bytes = self.wasm_runtime_memory_bytes();
        if let Err(error) = self.apply_memory_component_delta(prev_bytes, next_bytes) {
            self.wasm_runtime.modules.remove(&module_obj);
            return Err(error);
        }
        if label != Label::Public {
            self.join_object_mutation_label(module_obj, &label)?;
        }
        Ok((module_obj, label))
    }

    fn instantiate_wasm_module_object(
        &mut self,
        module_val: &Value,
        import_obj: &Value,
        extra_label: &Label,
        prototype_override: Option<ObjectId>,
    ) -> Result<(ObjectId, Label), InterpreterError> {
        let module_obj = match module_val {
            Value::Object(id) if self.wasm_runtime.modules.contains_key(id) => *id,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "WebAssembly.Module".to_string(),
                    got: module_val.type_name().to_string(),
                });
            }
        };
        if !matches!(import_obj, Value::Undefined) && !import_obj.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "undefined or importObject for WebAssembly.Instance".to_string(),
                got: import_obj.type_name().to_string(),
            });
        }
        let (vm, module_label) = {
            let record = self
                .wasm_runtime
                .modules
                .get(&module_obj)
                .ok_or(InterpreterError::ObjectNotFound { id: module_obj.0 })?;
            (Arc::clone(&record.vm), record.label.clone())
        };
        let mut label = module_label
            .join(extra_label)
            .join(&self.wasm_observe_input_label(module_val))
            .join(&self.wasm_observe_input_label(import_obj));
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }

        // Fail closed on declared imports: WasmNumericVm has no ambient host authority.
        let imports = vm.import_descriptors();
        if let Some(first_import) = imports.first() {
            return Err(self.throw_wasm_error(
                WasmErrorKind::Link,
                format!(
                    "WebAssembly import '{}.{}' ({}) is not authorized in numeric sandbox",
                    first_import.module, first_import.name, first_import.kind
                ),
                label,
            ));
        }

        let remaining_budget = self
            .config
            .instruction_budget
            .saturating_sub(self.instructions_executed);
        let (inst_result, start_executed) =
            Arc::clone(&vm).instantiate_owned_with_budget(remaining_budget);
        let owned_instance = match inst_result {
            Ok(instance) => {
                if start_executed > 0 {
                    self.charge_wasm_instructions(start_executed)?;
                }
                instance
            }
            Err(error) => {
                if matches!(error, WasmNumericVmError::InstructionBudgetExceeded { .. }) {
                    self.instructions_executed = self.config.instruction_budget;
                    return Err(InterpreterError::BudgetExhausted {
                        executed: self.config.instruction_budget,
                        budget: self.config.instruction_budget,
                    });
                }
                if start_executed > 0 {
                    self.charge_wasm_instructions(start_executed)?;
                }
                let kind = classify_wasm_error(&error);
                return Err(self.throw_wasm_error(kind, error.to_string(), label));
            }
        };

        let instance_proto = prototype_override
            .or(self.wasm_runtime.prototypes.instance)
            .unwrap_or(self.ensure_builtin_prototype("Object")?);
        let instance_obj = self.alloc_object_with_prototype(Some(instance_proto))?;
        let exports_obj = self.alloc_object_with_prototype(None)?;

        let mut memory_export: Option<(String, ObjectId)> = None;
        let mut table_exports_by_index: BTreeMap<u32, ObjectId> = BTreeMap::new();
        let mut global_exports_by_index: BTreeMap<u32, ObjectId> = BTreeMap::new();
        let mut table_objects = Vec::new();
        let mut global_objects = Vec::new();
        let descriptors = vm.export_descriptors();

        let setup_result: Result<(), InterpreterError> = (|| {
            for desc in &descriptors {
                let export_val = match desc.kind {
                    "function" => {
                        if let Some(func_index) = vm.export_function_index(&desc.name) {
                            Value::BuiltinFunction(BuiltinFunction::wasm_export_call_by_index(
                                func_index,
                                instance_obj,
                            ))
                        } else {
                            Value::BuiltinFunction(BuiltinFunction::wasm_export_call(
                                &desc.name,
                                instance_obj,
                            ))
                        }
                    }
                    "memory" => {
                        if let Some((_, existing_mem_obj)) = &memory_export {
                            Value::Object(*existing_mem_obj)
                        } else {
                            let mem_bytes =
                                owned_instance.memory_export(&desc.name).unwrap_or_default();
                            let buf_obj = self.alloc_array_buffer_object(mem_bytes.len())?;
                            if !mem_bytes.is_empty() {
                                self.with_array_buffer_bytes_mut(buf_obj, |backing| {
                                    backing[..mem_bytes.len()].copy_from_slice(mem_bytes);
                                })?;
                            }
                            if label != Label::Public {
                                self.join_object_mutation_label(buf_obj, &label)?;
                                self.join_binary_storage_label(buf_obj, &label)?;
                            }
                            let mem_proto = self
                                .wasm_runtime
                                .prototypes
                                .memory
                                .unwrap_or(self.ensure_builtin_prototype("Object")?);
                            let mem_obj = self.alloc_object_with_prototype(Some(mem_proto))?;
                            let prev_bytes = self.wasm_runtime_memory_bytes();
                            self.wasm_runtime.memories.insert(
                                mem_obj,
                                WasmMemoryRecord {
                                    backing: WasmMemoryBacking::InstanceBacked {
                                        instance_object: instance_obj,
                                        export_name: desc.name.clone(),
                                        buffer_object: buf_obj,
                                    },
                                    label: label.clone(),
                                },
                            );
                            let next_bytes = self.wasm_runtime_memory_bytes();
                            if let Err(error) =
                                self.apply_memory_component_delta(prev_bytes, next_bytes)
                            {
                                self.wasm_runtime.memories.remove(&mem_obj);
                                return Err(error);
                            }
                            memory_export = Some((desc.name.clone(), mem_obj));
                            if label != Label::Public {
                                self.join_object_mutation_label(mem_obj, &label)?;
                            }
                            Value::Object(mem_obj)
                        }
                    }
                    "table" => {
                        if let Some(tbl_idx) = vm.table_export_index(&desc.name)
                            && let Some(&existing_tbl_obj) = table_exports_by_index.get(&tbl_idx)
                        {
                            Value::Object(existing_tbl_obj)
                        } else {
                            let table_proto = self
                                .wasm_runtime
                                .prototypes
                                .table
                                .unwrap_or(self.ensure_builtin_prototype("Object")?);
                            let table_obj = self.alloc_object_with_prototype(Some(table_proto))?;
                            let prev_bytes = self.wasm_runtime_memory_bytes();
                            self.wasm_runtime.tables.insert(
                                table_obj,
                                WasmTableRecord {
                                    backing: WasmTableBacking::InstanceBacked {
                                        instance_object: instance_obj,
                                        export_name: desc.name.clone(),
                                    },
                                    label: label.clone(),
                                },
                            );
                            let next_bytes = self.wasm_runtime_memory_bytes();
                            if let Err(error) =
                                self.apply_memory_component_delta(prev_bytes, next_bytes)
                            {
                                self.wasm_runtime.tables.remove(&table_obj);
                                return Err(error);
                            }
                            if let Some(tbl_idx) = vm.table_export_index(&desc.name) {
                                table_exports_by_index.insert(tbl_idx, table_obj);
                            }
                            table_objects.push(table_obj);
                            if label != Label::Public {
                                self.join_object_mutation_label(table_obj, &label)?;
                            }
                            Value::Object(table_obj)
                        }
                    }
                    "global" => {
                        if let Some(global_idx) = vm.global_export_index(&desc.name)
                            && let Some(&existing_global_obj) =
                                global_exports_by_index.get(&global_idx)
                        {
                            Value::Object(existing_global_obj)
                        } else {
                            let global_proto = self
                                .wasm_runtime
                                .prototypes
                                .global
                                .unwrap_or(self.ensure_builtin_prototype("Object")?);
                            let global_obj =
                                self.alloc_object_with_prototype(Some(global_proto))?;
                            let prev_bytes = self.wasm_runtime_memory_bytes();
                            self.wasm_runtime.globals.insert(
                                global_obj,
                                WasmGlobalRecord {
                                    backing: WasmGlobalBacking::InstanceBacked {
                                        instance_object: instance_obj,
                                        export_name: desc.name.clone(),
                                    },
                                    label: label.clone(),
                                },
                            );
                            let next_bytes = self.wasm_runtime_memory_bytes();
                            if let Err(error) =
                                self.apply_memory_component_delta(prev_bytes, next_bytes)
                            {
                                self.wasm_runtime.globals.remove(&global_obj);
                                return Err(error);
                            }
                            if let Some(global_idx) = vm.global_export_index(&desc.name) {
                                global_exports_by_index.insert(global_idx, global_obj);
                            }
                            global_objects.push(global_obj);
                            if label != Label::Public {
                                self.join_object_mutation_label(global_obj, &label)?;
                            }
                            Value::Object(global_obj)
                        }
                    }
                    _ => continue,
                };
                self.set_object_property(exports_obj, desc.name.clone(), export_val)?;
                self.set_own_property_attributes(
                    exports_obj,
                    &RuntimePropertyKey::String(JsString::from(desc.name.as_str())),
                    PropertyAttributes {
                        writable: false,
                        enumerable: true,
                        configurable: false,
                    },
                )?;
            }

            // Per WebAssembly JS API §4.3, `instance.exports` is a frozen null-prototype object.
            self.mutate_heap(|heap| {
                if let Some(obj) = heap.get_mut(exports_obj.0 as usize) {
                    obj.is_non_extensible = true;
                    obj.is_frozen = true;
                }
            });

            self.set_object_property(
                instance_obj,
                "exports".to_string(),
                Value::Object(exports_obj),
            )?;
            self.set_own_property_attributes(
                instance_obj,
                &RuntimePropertyKey::String(JsString::from("exports")),
                PropertyAttributes {
                    writable: false,
                    enumerable: true,
                    configurable: true,
                },
            )?;
            Ok(())
        })();

        if let Err(error) = setup_result {
            self.rollback_partial_wasm_instance_exports(
                memory_export,
                &table_objects,
                &global_objects,
            );
            return Err(error);
        }

        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.instances.insert(
            instance_obj,
            WasmInstanceRecord {
                instance: owned_instance,
                module_object: module_obj,
                exports_object: exports_obj,
                memory_export: memory_export.clone(),
                table_objects: table_objects.clone(),
                global_objects: global_objects.clone(),
                label: label.clone(),
            },
        );
        let next_bytes = self.wasm_runtime_memory_bytes();
        if let Err(error) = self.apply_memory_component_delta(prev_bytes, next_bytes) {
            self.wasm_runtime.instances.remove(&instance_obj);
            self.rollback_partial_wasm_instance_exports(
                memory_export,
                &table_objects,
                &global_objects,
            );
            return Err(error);
        }

        if label != Label::Public {
            self.join_object_mutation_label(instance_obj, &label)?;
            self.join_object_mutation_label(exports_obj, &label)?;
        }
        Ok((instance_obj, label))
    }

    fn rollback_partial_wasm_instance_exports(
        &mut self,
        memory_export: Option<(String, ObjectId)>,
        table_objects: &[ObjectId],
        global_objects: &[ObjectId],
    ) {
        let prev = self.wasm_runtime_memory_bytes();
        if let Some((_, mem_obj)) = memory_export {
            self.wasm_runtime.memories.remove(&mem_obj);
        }
        for t_obj in table_objects {
            self.wasm_runtime.tables.remove(t_obj);
        }
        for g_obj in global_objects {
            self.wasm_runtime.globals.remove(g_obj);
        }
        let next = self.wasm_runtime_memory_bytes();
        let _ = self.apply_memory_component_delta(prev, next);
    }

    fn sync_instance_memory_js_to_wasm(
        &mut self,
        instance_obj: ObjectId,
    ) -> Result<Label, InterpreterError> {
        let Some((export_name, mem_obj)) = self
            .wasm_runtime
            .instances
            .get(&instance_obj)
            .and_then(|rec| rec.memory_export.clone())
        else {
            return Ok(Label::Public);
        };
        let Some((buf_obj, mem_label)) =
            self.wasm_runtime
                .memories
                .get(&mem_obj)
                .map(|rec| match &rec.backing {
                    WasmMemoryBacking::InstanceBacked { buffer_object, .. } => {
                        (*buffer_object, rec.label.clone())
                    }
                    WasmMemoryBacking::Standalone { buffer_object, .. } => {
                        (*buffer_object, rec.label.clone())
                    }
                })
        else {
            return Ok(Label::Public);
        };
        let mut label = mem_label;
        if let Some(buf_mut_label) = self.object_mutation_labels.get(&buf_obj) {
            label = label.join(buf_mut_label);
        }
        if let Some(buf_storage_label) = self.binary_storage_label_ref(buf_obj) {
            label = label.join(buf_storage_label);
        }
        if let Some(mem_mut_label) = self.object_mutation_labels.get(&mem_obj) {
            label = label.join(mem_mut_label);
        }
        let js_bytes = self.with_array_buffer_bytes(buf_obj, <[u8]>::to_vec).ok();
        if let Some(bytes) = js_bytes
            && let Some(rec) = self.wasm_runtime.instances.get_mut(&instance_obj)
            && let Some(wasm_mem) = rec.instance.memory_export_mut(&export_name)
            && wasm_mem.len() == bytes.len()
        {
            wasm_mem.copy_from_slice(&bytes);
        }
        Ok(label)
    }

    fn sync_instance_memory_wasm_to_js(
        &mut self,
        instance_obj: ObjectId,
        label: &Label,
        force_detach: bool,
    ) -> Result<Option<ObjectId>, InterpreterError> {
        let Some((export_name, mem_obj)) = self
            .wasm_runtime
            .instances
            .get(&instance_obj)
            .and_then(|rec| rec.memory_export.clone())
        else {
            return Ok(None);
        };
        let Some(wasm_bytes) = self
            .wasm_runtime
            .instances
            .get(&instance_obj)
            .and_then(|rec| rec.instance.memory_export(&export_name))
            .map(<[u8]>::to_vec)
        else {
            return Ok(None);
        };
        let Some(old_buf) =
            self.wasm_runtime
                .memories
                .get(&mem_obj)
                .map(|rec| match &rec.backing {
                    WasmMemoryBacking::InstanceBacked { buffer_object, .. }
                    | WasmMemoryBacking::Standalone { buffer_object, .. } => *buffer_object,
                })
        else {
            return Ok(None);
        };

        let existing_len = self
            .heap
            .get(old_buf.0 as usize)
            .and_then(|obj| obj.array_buffer.as_deref())
            .filter(|ab| !ab.detached)
            .map(|ab| ab.bytes.len());

        let active_buf = if !force_detach && existing_len == Some(wasm_bytes.len()) {
            if !wasm_bytes.is_empty() {
                self.with_array_buffer_bytes_mut(old_buf, |backing| {
                    backing[..wasm_bytes.len()].copy_from_slice(&wasm_bytes);
                })?;
            }
            old_buf
        } else {
            let _ = self.detach_array_buffer(old_buf);
            let new_buf = self.alloc_array_buffer_object(wasm_bytes.len())?;
            if !wasm_bytes.is_empty() {
                self.with_array_buffer_bytes_mut(new_buf, |backing| {
                    backing[..wasm_bytes.len()].copy_from_slice(&wasm_bytes);
                })?;
            }
            if let Some(rec) = self.wasm_runtime.memories.get_mut(&mem_obj)
                && let WasmMemoryBacking::InstanceBacked { buffer_object, .. } = &mut rec.backing
            {
                *buffer_object = new_buf;
            }
            new_buf
        };

        if let Some(rec) = self.wasm_runtime.memories.get_mut(&mem_obj) {
            rec.label = rec.label.join(label);
        }
        if *label != Label::Public {
            self.join_object_mutation_label(mem_obj, label)?;
            self.join_object_mutation_label(active_buf, label)?;
            self.join_binary_storage_label(active_buf, label)?;
        }
        Ok(Some(active_buf))
    }

    /// Call an exported WebAssembly function (`BuiltinFunctionKind::WebAssemblyExportCall`).
    pub(super) fn wasm_export_call(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let export_name = builtin
            .module_specifier
            .0
            .as_deref()
            .unwrap_or_default()
            .to_string();
        let instance_obj =
            builtin
                .bound_object
                .map(ObjectId)
                .ok_or_else(|| InterpreterError::InternalError {
                    details: format!("wasm export '{export_name}' missing bound instance"),
                })?;

        let (func_index, signature, instance_label) = {
            let record = self
                .wasm_runtime
                .instances
                .get(&instance_obj)
                .ok_or(InterpreterError::ObjectNotFound { id: instance_obj.0 })?;
            let func_index = export_name
                .strip_prefix("#fn:")
                .and_then(|digits| digits.parse::<u32>().ok())
                .or_else(|| record.instance.vm().export_function_index(&export_name))
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "exported wasm function".to_string(),
                    got: export_name.clone(),
                })?;
            let sig = record
                .instance
                .vm()
                .function_index_signature(func_index)
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "exported wasm function".to_string(),
                    got: export_name.clone(),
                })?;
            (func_index, sig, record.label.clone())
        };

        let mut call_label = instance_label.join(&self.join_arg_range_label(args)?);
        if let Some(exec_ctx) = self.active_execution_context_label() {
            call_label = call_label.join(exec_ctx);
        }
        if let Some(inst_mut) = self.object_mutation_labels.get(&instance_obj) {
            call_label = call_label.join(inst_mut);
        }

        // Convert JS arguments to typed Wasm boundary values (missing args -> undefined).
        let mut wasm_args = Vec::with_capacity(signature.params.len());
        for (idx, &param_ty) in signature.params.iter().enumerate() {
            let js_arg = self
                .builtin_arg(args, idx as u32)?
                .unwrap_or(Value::Undefined);
            call_label = call_label.join(&self.wasm_observe_input_label(&js_arg));
            wasm_args.push(self.js_value_to_wasm(module, &js_arg, param_ty)?);
            if let Some(coercion_label) = &self.pending_hostcall_result_label {
                call_label = call_label.join(coercion_label);
            }
        }

        // Sync any JS mutations made to `instance.exports.memory.buffer` into Wasm linear memory.
        let mem_in_label = self.sync_instance_memory_js_to_wasm(instance_obj)?;
        call_label = call_label.join(&mem_in_label);

        let remaining_budget = self
            .config
            .instruction_budget
            .saturating_sub(self.instructions_executed);
        let prev_bytes = self.wasm_runtime_memory_bytes();
        let (exec_result, executed_instructions) = {
            let record = self
                .wasm_runtime
                .instances
                .get_mut(&instance_obj)
                .ok_or(InterpreterError::ObjectNotFound { id: instance_obj.0 })?;
            record.label = record.label.join(&call_label);
            record
                .instance
                .call_function_with_budget(func_index, &wasm_args, remaining_budget)
        };
        let next_bytes = self.wasm_runtime_memory_bytes();
        self.apply_memory_component_delta(prev_bytes, next_bytes)?;

        // Sync Wasm memory writes back to JS even if a trap occurred (per Wasm spec,
        // completed stores before a trap remain visible).
        let _ = self.sync_instance_memory_wasm_to_js(instance_obj, &call_label, false)?;
        if call_label != Label::Public {
            self.join_object_mutation_label(instance_obj, &call_label)?;
            if let Some(rec) = self.wasm_runtime.instances.get(&instance_obj) {
                let table_objs = rec.table_objects.clone();
                let global_objs = rec.global_objects.clone();
                for t_obj in table_objs {
                    if let Some(t_rec) = self.wasm_runtime.tables.get_mut(&t_obj) {
                        t_rec.label = t_rec.label.join(&call_label);
                    }
                    self.join_object_mutation_label(t_obj, &call_label)?;
                }
                for g_obj in global_objs {
                    if let Some(g_rec) = self.wasm_runtime.globals.get_mut(&g_obj) {
                        g_rec.label = g_rec.label.join(&call_label);
                    }
                    self.join_object_mutation_label(g_obj, &call_label)?;
                }
            }
        }

        let execution = match exec_result {
            Ok(exec) => {
                self.charge_wasm_instructions(executed_instructions)?;
                exec
            }
            Err(error) => {
                if matches!(error, WasmNumericVmError::InstructionBudgetExceeded { .. }) {
                    self.instructions_executed = self.config.instruction_budget;
                    return Err(InterpreterError::BudgetExhausted {
                        executed: self.config.instruction_budget,
                        budget: self.config.instruction_budget,
                    });
                }
                // Always charge executed Wasm instructions even on trap so
                // `try { burn_then_trap(); } catch {}` cannot bypass instruction budgets.
                if executed_instructions > 0 {
                    self.charge_wasm_instructions(executed_instructions)?;
                }
                let kind = classify_wasm_error(&error);
                return Err(self.throw_wasm_error(kind, error.to_string(), call_label));
            }
        };

        let result_value = match execution.results.as_slice() {
            [] => Value::Undefined,
            [single] => Self::wasm_value_to_js(single),
            many => {
                let elements: Vec<Value> = many.iter().map(Self::wasm_value_to_js).collect();
                let arr = self.alloc_array_with_length(elements.len() as u64)?;
                for (i, val) in elements.into_iter().enumerate() {
                    self.set_object_property(arr, i.to_string(), val)?;
                }
                if call_label != Label::Public {
                    self.join_object_mutation_label(arr, &call_label)?;
                }
                Value::Object(arr)
            }
        };

        if call_label != Label::Public {
            self.join_into_pending_hostcall_result_label(Some(call_label))?;
        }
        Ok(result_value)
    }

    /// Handle `new WebAssembly.<Constructor>(...)`.
    pub(super) fn construct_wasm_constructor(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        prototype: ObjectId,
    ) -> Result<Value, InterpreterError> {
        let name = builtin.module_specifier.0.as_deref().unwrap_or_default();
        let arg_label = self.join_arg_range_label(args)?;
        match name {
            "CompileError" | "LinkError" | "RuntimeError" => {
                let kind = match name {
                    "CompileError" => WasmErrorKind::Compile,
                    "LinkError" => WasmErrorKind::Link,
                    _ => WasmErrorKind::Runtime,
                };
                let mut out_label =
                    arg_label.join(&self.wasm_observe_input_label(&Value::Undefined));
                let message = match self.builtin_arg(args, 0)? {
                    None | Some(Value::Undefined) => String::new(),
                    Some(v) => {
                        out_label = out_label.join(&self.wasm_observe_input_label(&v));
                        let s = self
                            .conversion_to_string(Some(module), v)?
                            .as_utf8_projection()
                            .to_owned();
                        self.observe_and_retain_wasm_label(&mut out_label)?;
                        s
                    }
                };
                let err_id = self.alloc_wasm_error_object(kind, message, Some(prototype))?;
                if out_label != Label::Public {
                    self.set_own_runtime_property_label(
                        err_id,
                        &RuntimePropertyKey::String(JsString::from("message")),
                        &out_label,
                    )?;
                    self.join_object_mutation_label(err_id, &out_label)?;
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Object(err_id))
            }
            "Module" => {
                let bytes_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let (module_obj, label) =
                    self.compile_wasm_module_object(&bytes_val, &arg_label, Some(prototype))?;
                if label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                }
                Ok(Value::Object(module_obj))
            }
            "Instance" => {
                let module_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let import_val = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                let (instance_obj, label) = self.instantiate_wasm_module_object(
                    &module_val,
                    &import_val,
                    &arg_label,
                    Some(prototype),
                )?;
                if label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(label))?;
                }
                Ok(Value::Object(instance_obj))
            }
            "Memory" => self.construct_wasm_memory(module, args, prototype, &arg_label),
            "Table" => self.construct_wasm_table(module, args, prototype, &arg_label),
            "Global" => self.construct_wasm_global(module, args, prototype, &arg_label),
            other => Err(InterpreterError::TypeError {
                expected: "WebAssembly constructor".to_string(),
                got: other.to_string(),
            }),
        }
    }

    /// Handle calling `WebAssembly.<Constructor>(...)` WITHOUT `new`.
    pub(super) fn call_wasm_constructor(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
    ) -> Result<Value, InterpreterError> {
        let name = builtin.module_specifier.0.as_deref().unwrap_or_default();
        match name {
            "CompileError" | "LinkError" | "RuntimeError" => {
                let kind = match name {
                    "CompileError" => WasmErrorKind::Compile,
                    "LinkError" => WasmErrorKind::Link,
                    _ => WasmErrorKind::Runtime,
                };
                let mut out_label = self
                    .join_arg_range_label(args)?
                    .join(&self.wasm_observe_input_label(&Value::Undefined));
                let message = match self.builtin_arg(args, 0)? {
                    None | Some(Value::Undefined) => String::new(),
                    Some(v) => {
                        out_label = out_label.join(&self.wasm_observe_input_label(&v));
                        let s = self
                            .conversion_to_string(Some(module), v)?
                            .as_utf8_projection()
                            .to_owned();
                        self.observe_and_retain_wasm_label(&mut out_label)?;
                        s
                    }
                };
                let err_id = self.alloc_wasm_error_object(kind, message, None)?;
                if out_label != Label::Public {
                    self.set_own_runtime_property_label(
                        err_id,
                        &RuntimePropertyKey::String(JsString::from("message")),
                        &out_label,
                    )?;
                    self.join_object_mutation_label(err_id, &out_label)?;
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Object(err_id))
            }
            _ => Err(InterpreterError::TypeError {
                expected: format!("new WebAssembly.{name}(...)"),
                got: format!("WebAssembly.{name} constructor requires 'new'"),
            }),
        }
    }

    fn construct_wasm_memory(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        prototype: ObjectId,
        arg_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let desc = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !desc.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "MemoryDescriptor object".to_string(),
                got: desc.type_name().to_string(),
            });
        }
        let mut label = arg_label.join(&self.wasm_observe_input_label(&desc));
        let initial_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("initial")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&initial_val));
        let initial =
            self.wasm_to_enforce_range_u32(module, &initial_val, "WebAssembly.Memory.initial")?;
        self.observe_and_retain_wasm_label(&mut label)?;
        if initial > WASM_MAX_PAGES {
            return Err(InterpreterError::RangeError {
                message: format!("WebAssembly.Memory initial pages {initial} out of range"),
            });
        }

        let max_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("maximum")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&max_val));
        let maximum = if matches!(max_val, Value::Undefined) {
            WASM_MAX_PAGES
        } else {
            let max_pages =
                self.wasm_to_enforce_range_u32(module, &max_val, "WebAssembly.Memory.maximum")?;
            self.observe_and_retain_wasm_label(&mut label)?;
            if max_pages > WASM_MAX_PAGES {
                return Err(InterpreterError::RangeError {
                    message: format!("WebAssembly.Memory maximum pages {max_pages} out of range"),
                });
            }
            if max_pages < initial {
                return Err(InterpreterError::RangeError {
                    message: format!(
                        "WebAssembly.Memory maximum ({max_pages}) is smaller than initial ({initial})"
                    ),
                });
            }
            max_pages
        };

        let byte_len = (initial as usize)
            .checked_mul(WASM_PAGE_BYTES)
            .ok_or_else(|| InterpreterError::RangeError {
                message: "WebAssembly.Memory byte size overflow".to_string(),
            })?;
        let buf_obj = self.alloc_array_buffer_object(byte_len)?;
        let mem_obj = self.alloc_object_with_prototype(Some(prototype))?;
        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.memories.insert(
            mem_obj,
            WasmMemoryRecord {
                backing: WasmMemoryBacking::Standalone {
                    current_pages: initial,
                    max_pages: maximum,
                    buffer_object: buf_obj,
                },
                label: label.clone(),
            },
        );
        let next_bytes = self.wasm_runtime_memory_bytes();
        if let Err(error) = self.apply_memory_component_delta(prev_bytes, next_bytes) {
            self.wasm_runtime.memories.remove(&mem_obj);
            return Err(error);
        }
        if label != Label::Public {
            self.join_object_mutation_label(mem_obj, &label)?;
            self.join_object_mutation_label(buf_obj, &label)?;
            self.join_binary_storage_label(buf_obj, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok(Value::Object(mem_obj))
    }

    fn validate_wasm_table_funcref_value(value: &Value, api: &str) -> Result<(), InterpreterError> {
        match value {
            Value::Null => Ok(()),
            Value::BuiltinFunction(bf) if bf.kind == BuiltinFunctionKind::WebAssemblyExportCall => {
                Ok(())
            }
            other => Err(InterpreterError::TypeError {
                expected: format!("null or WebAssembly exported function for {api}"),
                got: other.type_name().to_string(),
            }),
        }
    }

    fn resolve_instance_table_funcref(
        &self,
        instance_object: ObjectId,
        value: &Value,
        api: &str,
    ) -> Result<Option<u32>, InterpreterError> {
        match value {
            Value::Null => Ok(None),
            Value::BuiltinFunction(bf) if bf.kind == BuiltinFunctionKind::WebAssemblyExportCall => {
                if bf.bound_object != Some(instance_object.0) {
                    return Err(InterpreterError::TypeError {
                        expected: format!("WebAssembly function from the same instance for {api}"),
                        got: "WebAssembly function from a different instance".to_string(),
                    });
                }
                let spec = bf.module_specifier.0.as_deref().unwrap_or_default();
                let inst = self.wasm_runtime.instances.get(&instance_object).ok_or(
                    InterpreterError::ObjectNotFound {
                        id: instance_object.0,
                    },
                )?;
                let func_index = spec
                    .strip_prefix("#fn:")
                    .and_then(|digits| digits.parse::<u32>().ok())
                    .or_else(|| inst.instance.vm().export_function_index(spec))
                    .ok_or_else(|| InterpreterError::TypeError {
                        expected: format!("valid WebAssembly function index for {api}"),
                        got: spec.to_string(),
                    })?;
                Ok(Some(func_index))
            }
            other => Err(InterpreterError::TypeError {
                expected: format!("null or WebAssembly exported function for {api}"),
                got: other.type_name().to_string(),
            }),
        }
    }

    fn construct_wasm_table(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        prototype: ObjectId,
        arg_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let desc = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !desc.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "TableDescriptor object".to_string(),
                got: desc.type_name().to_string(),
            });
        }
        let mut label = arg_label.join(&self.wasm_observe_input_label(&desc));
        let elem_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("element")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&elem_val));
        let elem_str = self
            .conversion_to_string(Some(module), elem_val)?
            .as_utf8_projection()
            .to_owned();
        self.observe_and_retain_wasm_label(&mut label)?;
        let element_is_externref = match elem_str.as_str() {
            "anyfunc" | "funcref" => false,
            "externref" => true,
            _ => {
                return Err(InterpreterError::TypeError {
                    expected: "WebAssembly.Table element ('anyfunc', 'funcref', or 'externref')"
                        .to_string(),
                    got: elem_str,
                });
            }
        };

        let initial_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("initial")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&initial_val));
        let initial =
            self.wasm_to_enforce_range_u32(module, &initial_val, "WebAssembly.Table.initial")?;
        self.observe_and_retain_wasm_label(&mut label)?;
        if initial > WASM_MAX_TABLE_ELEMENTS {
            return Err(InterpreterError::RangeError {
                message: format!("WebAssembly.Table initial length {initial} out of range"),
            });
        }

        let max_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("maximum")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&max_val));
        let maximum = if matches!(max_val, Value::Undefined) {
            WASM_MAX_TABLE_ELEMENTS
        } else {
            let max_len =
                self.wasm_to_enforce_range_u32(module, &max_val, "WebAssembly.Table.maximum")?;
            self.observe_and_retain_wasm_label(&mut label)?;
            if max_len > WASM_MAX_TABLE_ELEMENTS {
                return Err(InterpreterError::RangeError {
                    message: format!("WebAssembly.Table maximum length {max_len} out of range"),
                });
            }
            if max_len < initial {
                return Err(InterpreterError::RangeError {
                    message: format!(
                        "WebAssembly.Table maximum ({max_len}) is smaller than initial ({initial})"
                    ),
                });
            }
            max_len
        };

        let init_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let init_entry = if matches!(init_arg, Value::Undefined) {
            if element_is_externref {
                Value::Undefined
            } else {
                Value::Null
            }
        } else {
            if !element_is_externref {
                Self::validate_wasm_table_funcref_value(&init_arg, "WebAssembly.Table")?;
            }
            init_arg.clone()
        };

        label = label.join(&self.wasm_observe_input_label(&init_arg));
        self.observe_and_retain_wasm_label(&mut label)?;
        let entries_bytes = (initial as u64).saturating_mul(16);
        if entries_bytes > 0 {
            self.check_temporary_memory_budget(entries_bytes)?;
        }
        let table_obj = self.alloc_object_with_prototype(Some(prototype))?;
        let entries = vec![init_entry; initial as usize];
        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.tables.insert(
            table_obj,
            WasmTableRecord {
                backing: WasmTableBacking::Standalone {
                    element_is_externref,
                    max_len: maximum,
                    entries,
                },
                label: label.clone(),
            },
        );
        let next_bytes = self.wasm_runtime_memory_bytes();
        if let Err(error) = self.apply_memory_component_delta(prev_bytes, next_bytes) {
            self.wasm_runtime.tables.remove(&table_obj);
            return Err(error);
        }
        if label != Label::Public {
            self.join_object_mutation_label(table_obj, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok(Value::Object(table_obj))
    }

    fn construct_wasm_global(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        prototype: ObjectId,
        arg_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let desc = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !desc.is_object_like() {
            return Err(InterpreterError::TypeError {
                expected: "GlobalDescriptor object".to_string(),
                got: desc.type_name().to_string(),
            });
        }
        let mut label = arg_label.join(&self.wasm_observe_input_label(&desc));
        let type_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("value")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&type_val));
        let type_str = self
            .conversion_to_string(Some(module), type_val)?
            .as_utf8_projection()
            .to_owned();
        self.observe_and_retain_wasm_label(&mut label)?;
        let value_type =
            wasm_value_type_from_str(&type_str).ok_or_else(|| InterpreterError::TypeError {
                expected: "wasm value type ('i32', 'i64', 'f32', 'f64')".to_string(),
                got: type_str,
            })?;
        let mutable_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("mutable")),
        )?;
        self.observe_and_retain_wasm_label(&mut label)?;
        label = label.join(&self.wasm_observe_input_label(&mutable_val));
        let mutable = mutable_val.is_truthy();

        let init_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        label = label.join(&self.wasm_observe_input_label(&init_arg));
        let initial_value = if matches!(init_arg, Value::Undefined) {
            match value_type {
                WasmValueType::I32 => WasmBoundaryValue::I32(0),
                WasmValueType::I64 => WasmBoundaryValue::I64(0),
                WasmValueType::F32 => WasmBoundaryValue::F32Bits(0),
                WasmValueType::F64 => WasmBoundaryValue::F64Bits(0),
            }
        } else {
            let v = self.js_value_to_wasm(module, &init_arg, value_type)?;
            self.observe_and_retain_wasm_label(&mut label)?;
            v
        };
        let global_obj = self.alloc_object_with_prototype(Some(prototype))?;
        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.globals.insert(
            global_obj,
            WasmGlobalRecord {
                backing: WasmGlobalBacking::Standalone {
                    value: initial_value,
                    mutable,
                },
                label: label.clone(),
            },
        );
        let next_bytes = self.wasm_runtime_memory_bytes();
        if let Err(error) = self.apply_memory_component_delta(prev_bytes, next_bytes) {
            self.wasm_runtime.globals.remove(&global_obj);
            return Err(error);
        }
        if label != Label::Public {
            self.join_object_mutation_label(global_obj, &label)?;
            self.join_into_pending_hostcall_result_label(Some(label))?;
        }
        Ok(Value::Object(global_obj))
    }

    /// Dispatch `BuiltinFunctionKind::WebAssemblyMethod`.
    pub(super) fn wasm_method_call(
        &mut self,
        module: &Ir3Module,
        builtin: &BuiltinFunction,
        args: RegRange,
        receiver: Option<Value>,
        receiver_register: Option<u32>,
    ) -> Result<Value, InterpreterError> {
        let method = builtin.module_specifier.0.as_deref().unwrap_or_default();
        let mut label = self.join_arg_range_label(args)?;
        if let Some(exec_ctx) = self.active_execution_context_label() {
            label = label.join(exec_ctx);
        }
        if let Some(reg) = receiver_register {
            label = label.join(self.get_register_label(reg)?);
        }
        match method {
            spec if spec.starts_with("WebAssembly.get:") => {
                let ctor_name = spec.strip_prefix("WebAssembly.get:").unwrap_or_default();
                // Always materialize onto the canonical `WebAssembly` global
                // object (never an arbitrary `Object.create(WebAssembly)` child
                // receiver) and return directly from `self.wasm_runtime.constructors`
                // so detached or inherited reads never leak `undefined`/`Accessor`.
                self.materialize_webassembly_constructors(self.wasm_runtime.global_object)?;
                let val = self
                    .wasm_runtime
                    .constructors
                    .as_ref()
                    .and_then(|ctors| ctors.get(ctor_name))
                    .unwrap_or(Value::Undefined);
                Ok(val)
            }
            spec if spec.starts_with("WebAssembly.set:") => {
                let ctor_name = spec.strip_prefix("WebAssembly.set:").unwrap_or_default();
                let next_value = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let target_obj = match receiver {
                    Some(Value::Object(id)) => Some(id),
                    _ => self.wasm_runtime.global_object,
                };
                if let Some(wasm_obj) = target_obj {
                    let _ = self.define_own_property_from_descriptor(
                        wasm_obj,
                        RuntimePropertyKey::String(JsString::from(ctor_name)),
                        PropertyDescriptorFields {
                            value: Some(next_value),
                            writable: Some(true),
                            enumerable: Some(false),
                            configurable: Some(true),
                            ..PropertyDescriptorFields::default()
                        },
                    )?;
                }
                Ok(Value::Undefined)
            }
            "validate" => {
                let bytes_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let (bytes, input_label) =
                    self.extract_wasm_buffer_source(&bytes_val, "WebAssembly.validate")?;
                let out_label = label.join(&input_label);
                let limits = self.wasm_limits_for_config();
                let valid = WasmNumericVm::parse(&bytes, limits).is_ok();
                if out_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Bool(valid))
            }
            "compile" => {
                self.materialize_webassembly_constructors(self.wasm_runtime.global_object)?;
                let bytes_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let input_label = label.join(&self.wasm_observe_input_label(&bytes_val));
                match self.compile_wasm_module_object(&bytes_val, &input_label, None) {
                    Ok((module_obj, out_label)) => {
                        let promise = self.create_fulfilled_promise(
                            Self::value_to_js_value(&Value::Object(module_obj)),
                            out_label.clone(),
                        )?;
                        if out_label != Label::Public {
                            self.join_into_pending_hostcall_result_label(Some(out_label))?;
                        }
                        Ok(Value::Promise(promise.0))
                    }
                    Err(error) => {
                        let (reason, reject_label) =
                            self.wasm_error_to_rejection_value(error, &input_label)?;
                        let promise = self.create_rejected_promise(
                            Self::value_to_js_value(&reason),
                            reject_label.clone(),
                        )?;
                        if reject_label != Label::Public {
                            self.join_into_pending_hostcall_result_label(Some(reject_label))?;
                        }
                        Ok(Value::Promise(promise.0))
                    }
                }
            }
            "instantiate" => {
                self.materialize_webassembly_constructors(self.wasm_runtime.global_object)?;
                let first_arg = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let import_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
                let input_label = label
                    .join(&self.wasm_observe_input_label(&first_arg))
                    .join(&self.wasm_observe_input_label(&import_arg));
                let is_existing_module = matches!(
                    first_arg,
                    Value::Object(id) if self.wasm_runtime.modules.contains_key(&id)
                );
                let outcome = if is_existing_module {
                    self.instantiate_wasm_module_object(&first_arg, &import_arg, &input_label, None)
                        .map(|(instance_obj, out_label)| (Value::Object(instance_obj), out_label))
                } else {
                    self.compile_wasm_module_object(&first_arg, &input_label, None)
                        .and_then(|(module_obj, mod_label)| {
                            let (instance_obj, inst_label) = self.instantiate_wasm_module_object(
                                &Value::Object(module_obj),
                                &import_arg,
                                &mod_label,
                                None,
                            )?;
                            let pair = self.alloc_object_with_properties(&[
                                ("module", Value::Object(module_obj)),
                                ("instance", Value::Object(instance_obj)),
                            ])?;
                            if inst_label != Label::Public {
                                self.join_object_mutation_label(pair, &inst_label)?;
                            }
                            Ok((Value::Object(pair), inst_label))
                        })
                };
                match outcome {
                    Ok((resolved, out_label)) => {
                        let promise = self.create_fulfilled_promise(
                            Self::value_to_js_value(&resolved),
                            out_label.clone(),
                        )?;
                        if out_label != Label::Public {
                            self.join_into_pending_hostcall_result_label(Some(out_label))?;
                        }
                        Ok(Value::Promise(promise.0))
                    }
                    Err(error) => {
                        let (reason, reject_label) =
                            self.wasm_error_to_rejection_value(error, &input_label)?;
                        let promise = self.create_rejected_promise(
                            Self::value_to_js_value(&reason),
                            reject_label.clone(),
                        )?;
                        if reject_label != Label::Public {
                            self.join_into_pending_hostcall_result_label(Some(reject_label))?;
                        }
                        Ok(Value::Promise(promise.0))
                    }
                }
            }
            "Module.exports" => {
                let module_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let module_obj = match module_val {
                    Value::Object(id) if self.wasm_runtime.modules.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Module".to_string(),
                            got: module_val.type_name().to_string(),
                        });
                    }
                };
                let (descriptors, mod_label) = {
                    let rec = self
                        .wasm_runtime
                        .modules
                        .get(&module_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: module_obj.0 })?;
                    (rec.vm.export_descriptors(), rec.label.clone())
                };
                let out_label = label
                    .join(&mod_label)
                    .join(&self.wasm_observe_input_label(&module_val));
                let arr = self.alloc_array_with_length(descriptors.len() as u64)?;
                for (idx, desc) in descriptors.into_iter().enumerate() {
                    let entry = self.alloc_object_with_properties(&[
                        ("name", Value::str(desc.name)),
                        ("kind", Value::str(desc.kind)),
                    ])?;
                    if out_label != Label::Public {
                        self.join_object_mutation_label(entry, &out_label)?;
                    }
                    self.set_object_property(arr, idx.to_string(), Value::Object(entry))?;
                }
                if out_label != Label::Public {
                    self.join_object_mutation_label(arr, &out_label)?;
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Object(arr))
            }
            "Module.imports" => {
                let module_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let module_obj = match module_val {
                    Value::Object(id) if self.wasm_runtime.modules.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Module".to_string(),
                            got: module_val.type_name().to_string(),
                        });
                    }
                };
                let (descriptors, mod_label) = {
                    let rec = self
                        .wasm_runtime
                        .modules
                        .get(&module_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: module_obj.0 })?;
                    (rec.vm.import_descriptors(), rec.label.clone())
                };
                let out_label = label
                    .join(&mod_label)
                    .join(&self.wasm_observe_input_label(&module_val));
                let arr = self.alloc_array_with_length(descriptors.len() as u64)?;
                for (idx, desc) in descriptors.into_iter().enumerate() {
                    let entry = self.alloc_object_with_properties(&[
                        ("module", Value::str(desc.module)),
                        ("name", Value::str(desc.name)),
                        ("kind", Value::str(desc.kind)),
                    ])?;
                    if out_label != Label::Public {
                        self.join_object_mutation_label(entry, &out_label)?;
                    }
                    self.set_object_property(arr, idx.to_string(), Value::Object(entry))?;
                }
                if out_label != Label::Public {
                    self.join_object_mutation_label(arr, &out_label)?;
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Object(arr))
            }
            "Memory.prototype.buffer" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let mem_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.memories.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Memory".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let (backing, rec_label) = {
                    let rec = self
                        .wasm_runtime
                        .memories
                        .get(&mem_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: mem_obj.0 })?;
                    (rec.backing.clone(), rec.label.clone())
                };
                let mut out_label = label
                    .join(&rec_label)
                    .join(&self.wasm_observe_input_label(&receiver));
                let buf_obj = match backing {
                    WasmMemoryBacking::Standalone { buffer_object, .. } => buffer_object,
                    WasmMemoryBacking::InstanceBacked {
                        instance_object,
                        buffer_object,
                        ..
                    } => {
                        if let Some(inst) = self.wasm_runtime.instances.get(&instance_object) {
                            out_label = out_label.join(&inst.label);
                        }
                        if let Some(inst_mut) = self.object_mutation_labels.get(&instance_object) {
                            out_label = out_label.join(inst_mut);
                        }
                        // Return the live ArrayBuffer directly when attached so JS
                        // mutations made since the last Wasm call are NEVER clobbered;
                        // only re-materialize from Wasm if externally detached.
                        let is_detached = self
                            .heap
                            .get(buffer_object.0 as usize)
                            .and_then(|obj| obj.array_buffer.as_deref())
                            .is_none_or(|ab| ab.detached);
                        if is_detached {
                            self.sync_instance_memory_wasm_to_js(
                                instance_object,
                                &out_label,
                                false,
                            )?
                            .unwrap_or(buffer_object)
                        } else {
                            buffer_object
                        }
                    }
                };
                if let Some(buf_mut) = self.object_mutation_labels.get(&buf_obj) {
                    out_label = out_label.join(buf_mut);
                }
                if let Some(buf_store) = self.binary_storage_label_ref(buf_obj) {
                    out_label = out_label.join(buf_store);
                }
                if out_label != Label::Public {
                    if let Some(rec) = self.wasm_runtime.memories.get_mut(&mem_obj) {
                        rec.label = rec.label.join(&out_label);
                    }
                    self.join_object_mutation_label(mem_obj, &out_label)?;
                    self.join_object_mutation_label(buf_obj, &out_label)?;
                    self.join_binary_storage_label(buf_obj, &out_label)?;
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Object(buf_obj))
            }
            "Memory.prototype.grow" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let mem_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.memories.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Memory".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let delta_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let delta =
                    self.wasm_to_enforce_range_u32(module, &delta_val, "WebAssembly.Memory.grow")?;
                if delta > WASM_MAX_PAGES {
                    return Err(InterpreterError::RangeError {
                        message: format!("WebAssembly.Memory.grow delta {delta} out of range"),
                    });
                }
                let (backing, rec_label) = {
                    let rec = self
                        .wasm_runtime
                        .memories
                        .get(&mem_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: mem_obj.0 })?;
                    (rec.backing.clone(), rec.label.clone())
                };
                let mut out_label = label
                    .join(&rec_label)
                    .join(&self.wasm_observe_input_label(&receiver))
                    .join(&self.wasm_observe_input_label(&delta_val));
                if let Some(coercion_label) = &self.pending_hostcall_result_label {
                    out_label = out_label.join(coercion_label);
                }
                let old_pages = match backing {
                    WasmMemoryBacking::Standalone {
                        current_pages,
                        max_pages,
                        buffer_object,
                    } => {
                        // Preserve IFC taint from the old ArrayBuffer into the new
                        // grown buffer (prevents Secret->Public taint laundering).
                        if let Some(buf_mut) = self.object_mutation_labels.get(&buffer_object) {
                            out_label = out_label.join(buf_mut);
                        }
                        if let Some(buf_store) = self.binary_storage_label_ref(buffer_object) {
                            out_label = out_label.join(buf_store);
                        }
                        self.observe_and_retain_wasm_label(&mut out_label)?;
                        let old_pages = current_pages;
                        let new_pages = old_pages.checked_add(delta).ok_or_else(|| {
                            InterpreterError::RangeError {
                                message: "WebAssembly.Memory.grow overflow".to_string(),
                            }
                        })?;
                        if new_pages > max_pages {
                            return Err(InterpreterError::RangeError {
                                message: format!(
                                    "WebAssembly.Memory.grow exceeds maximum {max_pages} pages"
                                ),
                            });
                        }
                        let new_byte_len = (new_pages as usize)
                            .checked_mul(WASM_PAGE_BYTES)
                            .ok_or_else(|| InterpreterError::RangeError {
                                message: "WebAssembly.Memory.grow byte size overflow".to_string(),
                            })?;
                        let old_bytes = self
                            .with_array_buffer_bytes(buffer_object, <[u8]>::to_vec)
                            .unwrap_or_default();
                        let new_buf = self.alloc_array_buffer_object(new_byte_len)?;
                        let copy_len = old_bytes.len().min(new_byte_len);
                        if copy_len > 0 {
                            self.with_array_buffer_bytes_mut(new_buf, |backing| {
                                backing[..copy_len].copy_from_slice(&old_bytes[..copy_len]);
                            })?;
                        }
                        let _ = self.detach_array_buffer(buffer_object);
                        if let Some(rec) = self.wasm_runtime.memories.get_mut(&mem_obj) {
                            rec.label = rec.label.join(&out_label);
                            if let WasmMemoryBacking::Standalone {
                                current_pages,
                                buffer_object,
                                ..
                            } = &mut rec.backing
                            {
                                *current_pages = new_pages;
                                *buffer_object = new_buf;
                            }
                        }
                        if out_label != Label::Public {
                            self.join_object_mutation_label(mem_obj, &out_label)?;
                            self.join_object_mutation_label(new_buf, &out_label)?;
                            self.join_binary_storage_label(new_buf, &out_label)?;
                        }
                        old_pages as i32
                    }
                    WasmMemoryBacking::InstanceBacked {
                        instance_object,
                        export_name,
                        buffer_object,
                    } => {
                        let mem_in_label = self.sync_instance_memory_js_to_wasm(instance_object)?;
                        out_label = out_label.join(&mem_in_label);
                        if let Some(inst) = self.wasm_runtime.instances.get(&instance_object) {
                            out_label = out_label.join(&inst.label);
                        }
                        if let Some(inst_mut) = self.object_mutation_labels.get(&instance_object) {
                            out_label = out_label.join(inst_mut);
                        }
                        self.observe_and_retain_wasm_label(&mut out_label)?;
                        let (cur_pages, max_pages) = self
                            .wasm_runtime
                            .instances
                            .get(&instance_object)
                            .map(|rec| {
                                let cur = rec
                                    .instance
                                    .memory_export(&export_name)
                                    .map_or(0u32, |b| (b.len() / WASM_PAGE_BYTES) as u32);
                                let max = rec
                                    .instance
                                    .memory_export_max_pages(&export_name)
                                    .unwrap_or(WASM_MAX_PAGES);
                                (cur, max)
                            })
                            .unwrap_or((0, WASM_MAX_PAGES));
                        let Some(new_pages) = cur_pages.checked_add(delta) else {
                            return Err(InterpreterError::RangeError {
                                message: "WebAssembly.Memory.grow failed: maximum exceeded"
                                    .to_string(),
                            });
                        };
                        if new_pages > max_pages {
                            return Err(InterpreterError::RangeError {
                                message: "WebAssembly.Memory.grow failed: maximum exceeded"
                                    .to_string(),
                            });
                        }
                        let attached_js_bytes = self
                            .heap
                            .get(buffer_object.0 as usize)
                            .and_then(|obj| obj.array_buffer.as_deref())
                            .filter(|ab| !ab.detached)
                            .map_or(0u64, |ab| ab.bytes.len() as u64);
                        let delta_bytes = (delta as u64).saturating_mul(WASM_PAGE_BYTES as u64);
                        let new_js_bytes =
                            (new_pages as u64).saturating_mul(WASM_PAGE_BYTES as u64);
                        let js_net_growth = new_js_bytes.saturating_sub(attached_js_bytes);
                        let growth_bytes = delta_bytes
                            .saturating_add(js_net_growth)
                            .saturating_add(WASM_HANDLE_BASE_BYTES.max(512));
                        self.check_temporary_memory_budget(growth_bytes)?;
                        let prev_bytes = self.wasm_runtime_memory_bytes();
                        let grown = {
                            let rec = self
                                .wasm_runtime
                                .instances
                                .get_mut(&instance_object)
                                .ok_or(InterpreterError::ObjectNotFound {
                                    id: instance_object.0,
                                })?;
                            rec.instance.grow_memory_export(&export_name, delta)
                        };
                        let next_bytes = self.wasm_runtime_memory_bytes();
                        self.apply_memory_component_delta(prev_bytes, next_bytes)?;
                        let old_pages = match grown {
                            Ok(prev) if prev >= 0 => prev,
                            Ok(_) => {
                                return Err(InterpreterError::RangeError {
                                    message: "WebAssembly.Memory.grow failed: maximum exceeded"
                                        .to_string(),
                                });
                            }
                            Err(error) => {
                                return Err(self.throw_wasm_error(
                                    classify_wasm_error(&error),
                                    error.to_string(),
                                    out_label,
                                ));
                            }
                        };
                        if let Some(rec) = self.wasm_runtime.instances.get_mut(&instance_object) {
                            rec.label = rec.label.join(&out_label);
                        }
                        // Per WebAssembly JS API §5.2, `Memory.prototype.grow` MUST
                        // detach the old ArrayBuffer even when `delta == 0`.
                        let _ = self.sync_instance_memory_wasm_to_js(
                            instance_object,
                            &out_label,
                            true,
                        )?;
                        if out_label != Label::Public {
                            self.join_object_mutation_label(instance_object, &out_label)?;
                        }
                        old_pages
                    }
                };
                if out_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Int(i64::from(old_pages)))
            }
            "Table.prototype.length" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let table_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.tables.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Table".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let mut out_label = label.join(&self.wasm_observe_input_label(&receiver));
                let len = {
                    let rec = self
                        .wasm_runtime
                        .tables
                        .get(&table_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: table_obj.0 })?;
                    out_label = out_label.join(&rec.label);
                    match &rec.backing {
                        WasmTableBacking::Standalone { entries, .. } => entries.len() as u32,
                        WasmTableBacking::InstanceBacked {
                            instance_object,
                            export_name,
                        } => {
                            let inst = self.wasm_runtime.instances.get(instance_object).ok_or(
                                InterpreterError::ObjectNotFound {
                                    id: instance_object.0,
                                },
                            )?;
                            out_label = out_label.join(&inst.label);
                            if let Some(inst_mut) = self.object_mutation_labels.get(instance_object)
                            {
                                out_label = out_label.join(inst_mut);
                            }
                            inst.instance.table_export_len(export_name).ok_or_else(|| {
                                InterpreterError::InternalError {
                                    details: format!("missing wasm table export '{export_name}'"),
                                }
                            })?
                        }
                    }
                };
                if out_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Int(i64::from(len)))
            }
            "Table.prototype.get" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let table_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.tables.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Table".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let index_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let index =
                    self.wasm_to_enforce_range_u32(module, &index_val, "WebAssembly.Table.get")?;
                let mut out_label = label
                    .join(&self.wasm_observe_input_label(&receiver))
                    .join(&self.wasm_observe_input_label(&index_val));
                if let Some(coercion_label) = &self.pending_hostcall_result_label {
                    out_label = out_label.join(coercion_label);
                }
                enum TableGetOutcome {
                    Value(Value),
                    RangeOutOfBounds(String),
                    WasmError(WasmNumericVmError),
                }
                let outcome = {
                    let rec = self
                        .wasm_runtime
                        .tables
                        .get(&table_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: table_obj.0 })?;
                    out_label = out_label.join(&rec.label);
                    match &rec.backing {
                        WasmTableBacking::Standalone { entries, .. } => {
                            match entries.get(index as usize).cloned() {
                                Some(val) => TableGetOutcome::Value(val),
                                None => TableGetOutcome::RangeOutOfBounds(format!(
                                    "WebAssembly.Table.get index {index} out of bounds (length {})",
                                    entries.len()
                                )),
                            }
                        }
                        WasmTableBacking::InstanceBacked {
                            instance_object,
                            export_name,
                        } => {
                            let inst = self.wasm_runtime.instances.get(instance_object).ok_or(
                                InterpreterError::ObjectNotFound {
                                    id: instance_object.0,
                                },
                            )?;
                            out_label = out_label.join(&inst.label);
                            if let Some(inst_mut) = self.object_mutation_labels.get(instance_object)
                            {
                                out_label = out_label.join(inst_mut);
                            }
                            match inst.instance.table_export_get(export_name, index) {
                                Ok(Some(func_idx)) => {
                                    TableGetOutcome::Value(Value::BuiltinFunction(
                                        BuiltinFunction::wasm_export_call_by_index(
                                            func_idx,
                                            *instance_object,
                                        ),
                                    ))
                                }
                                Ok(None) => TableGetOutcome::Value(Value::Null),
                                Err(WasmNumericVmError::State(
                                    WasmStateError::TableElementOutOfBounds { .. },
                                )) => TableGetOutcome::RangeOutOfBounds(format!(
                                    "WebAssembly.Table.get index {index} out of bounds"
                                )),
                                Err(error) => TableGetOutcome::WasmError(error),
                            }
                        }
                    }
                };
                self.observe_and_retain_wasm_label(&mut out_label)?;
                let result = match outcome {
                    TableGetOutcome::Value(val) => val,
                    TableGetOutcome::RangeOutOfBounds(message) => {
                        return Err(InterpreterError::RangeError { message });
                    }
                    TableGetOutcome::WasmError(error) => {
                        return Err(self.throw_wasm_error(
                            classify_wasm_error(&error),
                            error.to_string(),
                            out_label,
                        ));
                    }
                };
                if out_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(result)
            }
            "Table.prototype.set" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let table_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.tables.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Table".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let index_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let index =
                    self.wasm_to_enforce_range_u32(module, &index_val, "WebAssembly.Table.set")?;
                let raw_arg = self.builtin_arg(args, 1)?;
                let mut write_label = label
                    .join(&self.wasm_observe_input_label(&receiver))
                    .join(&self.wasm_observe_input_label(&index_val));
                if let Some(raw_val) = &raw_arg {
                    write_label = write_label.join(&self.wasm_observe_input_label(raw_val));
                }
                if let Some(coercion_label) = &self.pending_hostcall_result_label {
                    write_label = write_label.join(coercion_label);
                }
                enum TableSetTarget {
                    Standalone {
                        element_is_externref: bool,
                    },
                    InstanceBacked {
                        instance_object: ObjectId,
                        export_name: String,
                    },
                }
                let (target, rec_label) = {
                    let rec = self
                        .wasm_runtime
                        .tables
                        .get(&table_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: table_obj.0 })?;
                    let target = match &rec.backing {
                        WasmTableBacking::Standalone {
                            element_is_externref,
                            ..
                        } => TableSetTarget::Standalone {
                            element_is_externref: *element_is_externref,
                        },
                        WasmTableBacking::InstanceBacked {
                            instance_object,
                            export_name,
                        } => TableSetTarget::InstanceBacked {
                            instance_object: *instance_object,
                            export_name: export_name.clone(),
                        },
                    };
                    (target, rec.label.clone())
                };
                let mut err_label = write_label.join(&rec_label);
                if let TableSetTarget::InstanceBacked {
                    instance_object, ..
                } = &target
                {
                    if let Some(inst) = self.wasm_runtime.instances.get(instance_object) {
                        err_label = err_label.join(&inst.label);
                    }
                    if let Some(inst_mut) = self.object_mutation_labels.get(instance_object) {
                        err_label = err_label.join(inst_mut);
                    }
                }
                self.observe_and_retain_wasm_label(&mut err_label)?;
                match target {
                    TableSetTarget::Standalone {
                        element_is_externref,
                    } => {
                        let stored = match raw_arg {
                            None => {
                                if element_is_externref {
                                    Value::Undefined
                                } else {
                                    Value::Null
                                }
                            }
                            Some(raw_val) => {
                                if !element_is_externref {
                                    Self::validate_wasm_table_funcref_value(
                                        &raw_val,
                                        "WebAssembly.Table.set",
                                    )?;
                                }
                                raw_val
                            }
                        };
                        let rec = self
                            .wasm_runtime
                            .tables
                            .get_mut(&table_obj)
                            .ok_or(InterpreterError::ObjectNotFound { id: table_obj.0 })?;
                        if let WasmTableBacking::Standalone { entries, .. } = &mut rec.backing {
                            let len = entries.len();
                            let slot = entries.get_mut(index as usize).ok_or_else(|| {
                                InterpreterError::RangeError {
                                    message: format!(
                                        "WebAssembly.Table.set index {index} out of bounds (length {len})"
                                    ),
                                }
                            })?;
                            *slot = stored;
                        }
                        rec.label = rec.label.join(&write_label);
                    }
                    TableSetTarget::InstanceBacked {
                        instance_object,
                        export_name,
                    } => {
                        let fn_idx = match raw_arg {
                            None => None,
                            Some(raw_val) => self.resolve_instance_table_funcref(
                                instance_object,
                                &raw_val,
                                "WebAssembly.Table.set",
                            )?,
                        };
                        let inst = self
                            .wasm_runtime
                            .instances
                            .get_mut(&instance_object)
                            .ok_or(InterpreterError::ObjectNotFound {
                                id: instance_object.0,
                            })?;
                        match inst.instance.table_export_set(&export_name, index, fn_idx) {
                            Ok(()) => {
                                inst.label = inst.label.join(&write_label);
                            }
                            Err(WasmNumericVmError::State(
                                WasmStateError::TableElementOutOfBounds { .. },
                            )) => {
                                return Err(InterpreterError::RangeError {
                                    message: format!(
                                        "WebAssembly.Table.set index {index} out of bounds"
                                    ),
                                });
                            }
                            Err(error) => {
                                return Err(self.throw_wasm_error(
                                    classify_wasm_error(&error),
                                    error.to_string(),
                                    write_label,
                                ));
                            }
                        }
                        if let Some(rec) = self.wasm_runtime.tables.get_mut(&table_obj) {
                            rec.label = rec.label.join(&write_label);
                        }
                        if write_label != Label::Public {
                            self.join_object_mutation_label(instance_object, &write_label)?;
                        }
                    }
                }
                if write_label != Label::Public {
                    self.join_object_mutation_label(table_obj, &write_label)?;
                }
                Ok(Value::Undefined)
            }
            "Table.prototype.grow" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let table_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.tables.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Table".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let delta_val = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let delta =
                    self.wasm_to_enforce_range_u32(module, &delta_val, "WebAssembly.Table.grow")?;
                let init_arg = self.builtin_arg(args, 1)?;
                let mut out_label = label
                    .join(&self.wasm_observe_input_label(&receiver))
                    .join(&self.wasm_observe_input_label(&delta_val));
                if let Some(val) = &init_arg {
                    out_label = out_label.join(&self.wasm_observe_input_label(val));
                }
                if let Some(coercion_label) = &self.pending_hostcall_result_label {
                    out_label = out_label.join(coercion_label);
                }
                enum TableGrowTarget {
                    Standalone {
                        element_is_externref: bool,
                        max_len: u32,
                        cur_len: u32,
                    },
                    InstanceBacked {
                        instance_object: ObjectId,
                        export_name: String,
                    },
                }
                let (target, rec_label) = {
                    let rec = self
                        .wasm_runtime
                        .tables
                        .get(&table_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: table_obj.0 })?;
                    let target = match &rec.backing {
                        WasmTableBacking::Standalone {
                            element_is_externref,
                            max_len,
                            entries,
                        } => TableGrowTarget::Standalone {
                            element_is_externref: *element_is_externref,
                            max_len: *max_len,
                            cur_len: entries.len() as u32,
                        },
                        WasmTableBacking::InstanceBacked {
                            instance_object,
                            export_name,
                        } => TableGrowTarget::InstanceBacked {
                            instance_object: *instance_object,
                            export_name: export_name.clone(),
                        },
                    };
                    (target, rec.label.clone())
                };
                out_label = out_label.join(&rec_label);
                self.observe_and_retain_wasm_label(&mut out_label)?;
                let old_len = match target {
                    TableGrowTarget::Standalone {
                        element_is_externref,
                        max_len,
                        cur_len,
                    } => {
                        let init_entry = match init_arg {
                            None => {
                                if element_is_externref {
                                    Value::Undefined
                                } else {
                                    Value::Null
                                }
                            }
                            Some(val) => {
                                if !element_is_externref {
                                    Self::validate_wasm_table_funcref_value(
                                        &val,
                                        "WebAssembly.Table.grow",
                                    )?;
                                }
                                val
                            }
                        };
                        let new_len = cur_len.checked_add(delta).ok_or_else(|| {
                            InterpreterError::RangeError {
                                message: "WebAssembly.Table.grow overflow".to_string(),
                            }
                        })?;
                        if new_len > max_len {
                            return Err(InterpreterError::RangeError {
                                message: format!(
                                    "WebAssembly.Table.grow exceeds maximum {max_len} elements"
                                ),
                            });
                        }
                        let growth_bytes = (delta as u64).saturating_mul(16);
                        if growth_bytes > 0 {
                            self.check_temporary_memory_budget(growth_bytes)?;
                        }
                        let prev_bytes = self.wasm_runtime_memory_bytes();
                        if let Some(rec) = self.wasm_runtime.tables.get_mut(&table_obj)
                            && let WasmTableBacking::Standalone { entries, .. } = &mut rec.backing
                        {
                            entries.resize(new_len as usize, init_entry);
                        }
                        let next_bytes = self.wasm_runtime_memory_bytes();
                        if let Err(error) =
                            self.apply_memory_component_delta(prev_bytes, next_bytes)
                        {
                            if let Some(rec) = self.wasm_runtime.tables.get_mut(&table_obj)
                                && let WasmTableBacking::Standalone { entries, .. } =
                                    &mut rec.backing
                            {
                                entries.truncate(cur_len as usize);
                            }
                            return Err(error);
                        }
                        if let Some(rec) = self.wasm_runtime.tables.get_mut(&table_obj) {
                            rec.label = rec.label.join(&out_label);
                        }
                        cur_len
                    }
                    TableGrowTarget::InstanceBacked {
                        instance_object,
                        export_name,
                    } => {
                        let init_fn = match init_arg {
                            None => None,
                            Some(val) => self.resolve_instance_table_funcref(
                                instance_object,
                                &val,
                                "WebAssembly.Table.grow",
                            )?,
                        };
                        if let Some(inst) = self.wasm_runtime.instances.get(&instance_object) {
                            out_label = out_label.join(&inst.label);
                        }
                        if let Some(inst_mut) = self.object_mutation_labels.get(&instance_object) {
                            out_label = out_label.join(inst_mut);
                        }
                        self.observe_and_retain_wasm_label(&mut out_label)?;
                        let (cur_len, max_len) = self
                            .wasm_runtime
                            .instances
                            .get(&instance_object)
                            .map(|rec| {
                                let cur = rec.instance.table_export_len(&export_name).unwrap_or(0);
                                let max = rec
                                    .instance
                                    .table_export_max(&export_name)
                                    .unwrap_or(WASM_MAX_TABLE_ELEMENTS);
                                (cur, max)
                            })
                            .unwrap_or((0, WASM_MAX_TABLE_ELEMENTS));
                        if cur_len.checked_add(delta).is_none_or(|n| n > max_len) {
                            return Err(InterpreterError::RangeError {
                                message: "WebAssembly.Table.grow failed: maximum exceeded"
                                    .to_string(),
                            });
                        }
                        let growth_bytes = (delta as u64).saturating_mul(16);
                        if growth_bytes > 0 {
                            self.check_temporary_memory_budget(growth_bytes)?;
                        }
                        let prev_bytes = self.wasm_runtime_memory_bytes();
                        let grown = {
                            let inst = self
                                .wasm_runtime
                                .instances
                                .get_mut(&instance_object)
                                .ok_or(InterpreterError::ObjectNotFound {
                                    id: instance_object.0,
                                })?;
                            inst.instance
                                .grow_table_export(&export_name, delta, init_fn)
                        };
                        let next_bytes = self.wasm_runtime_memory_bytes();
                        self.apply_memory_component_delta(prev_bytes, next_bytes)?;
                        let prev = match grown {
                            Ok(prev) => prev,
                            Err(WasmNumericVmError::State(WasmStateError::LimitExceeded {
                                ..
                            })) => {
                                return Err(InterpreterError::RangeError {
                                    message: "WebAssembly.Table.grow failed: limit exceeded"
                                        .to_string(),
                                });
                            }
                            Err(error) => {
                                return Err(self.throw_wasm_error(
                                    classify_wasm_error(&error),
                                    error.to_string(),
                                    out_label,
                                ));
                            }
                        };
                        if let Some(inst) = self.wasm_runtime.instances.get_mut(&instance_object) {
                            inst.label = inst.label.join(&out_label);
                        }
                        if let Some(rec) = self.wasm_runtime.tables.get_mut(&table_obj) {
                            rec.label = rec.label.join(&out_label);
                        }
                        if out_label != Label::Public {
                            self.join_object_mutation_label(instance_object, &out_label)?;
                        }
                        prev
                    }
                };
                if out_label != Label::Public {
                    self.join_object_mutation_label(table_obj, &out_label)?;
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Int(i64::from(old_len)))
            }
            "Global.prototype.getValue" | "Global.prototype.valueOf" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let global_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.globals.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Global".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let (backing, rec_label) = {
                    let rec = self
                        .wasm_runtime
                        .globals
                        .get(&global_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: global_obj.0 })?;
                    (rec.backing.clone(), rec.label.clone())
                };
                let mut out_label = label
                    .join(&rec_label)
                    .join(&self.wasm_observe_input_label(&receiver));
                let val = match backing {
                    WasmGlobalBacking::Standalone { value, .. } => value,
                    WasmGlobalBacking::InstanceBacked {
                        instance_object,
                        export_name,
                    } => {
                        let inst = self.wasm_runtime.instances.get(&instance_object).ok_or(
                            InterpreterError::ObjectNotFound {
                                id: instance_object.0,
                            },
                        )?;
                        out_label = out_label.join(&inst.label);
                        if let Some(inst_mut) = self.object_mutation_labels.get(&instance_object) {
                            out_label = out_label.join(inst_mut);
                        }
                        inst.instance
                            .global_export(&export_name)
                            .map(|(v, _)| v.clone())
                            .ok_or_else(|| InterpreterError::InternalError {
                                details: format!("missing wasm global export '{export_name}'"),
                            })?
                    }
                };
                if out_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Self::wasm_value_to_js(&val))
            }
            "Global.prototype.setValue" => {
                let receiver = receiver.unwrap_or(Value::Undefined);
                let global_obj = match receiver {
                    Value::Object(id) if self.wasm_runtime.globals.contains_key(&id) => id,
                    _ => {
                        return Err(InterpreterError::TypeError {
                            expected: "WebAssembly.Global".to_string(),
                            got: receiver.type_name().to_string(),
                        });
                    }
                };
                let next_js = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
                let mut write_label = label
                    .join(&self.wasm_observe_input_label(&receiver))
                    .join(&self.wasm_observe_input_label(&next_js));
                let (value_type, mutable, backing) = {
                    let rec = self
                        .wasm_runtime
                        .globals
                        .get(&global_obj)
                        .ok_or(InterpreterError::ObjectNotFound { id: global_obj.0 })?;
                    match &rec.backing {
                        WasmGlobalBacking::Standalone { value, mutable } => {
                            (value.value_type(), *mutable, rec.backing.clone())
                        }
                        WasmGlobalBacking::InstanceBacked {
                            instance_object,
                            export_name,
                        } => {
                            let inst = self.wasm_runtime.instances.get(instance_object).ok_or(
                                InterpreterError::ObjectNotFound {
                                    id: instance_object.0,
                                },
                            )?;
                            let (val, is_mut) = inst
                                .instance
                                .global_export(export_name)
                                .ok_or_else(|| InterpreterError::InternalError {
                                    details: format!("missing wasm global export '{export_name}'"),
                                })?;
                            (val.value_type(), is_mut, rec.backing.clone())
                        }
                    }
                };
                if !mutable {
                    return Err(InterpreterError::TypeError {
                        expected: "mutable WebAssembly.Global".to_string(),
                        got: "immutable WebAssembly.Global".to_string(),
                    });
                }
                let converted = self.js_value_to_wasm(module, &next_js, value_type)?;
                if let Some(coercion_label) = &self.pending_hostcall_result_label {
                    write_label = write_label.join(coercion_label);
                }
                match backing {
                    WasmGlobalBacking::Standalone { .. } => {
                        if let Some(rec) = self.wasm_runtime.globals.get_mut(&global_obj) {
                            rec.label = rec.label.join(&write_label);
                            if let WasmGlobalBacking::Standalone { value, .. } = &mut rec.backing {
                                *value = converted;
                            }
                        }
                    }
                    WasmGlobalBacking::InstanceBacked {
                        instance_object,
                        export_name,
                    } => {
                        let set_result = self
                            .wasm_runtime
                            .instances
                            .get_mut(&instance_object)
                            .ok_or(InterpreterError::ObjectNotFound {
                                id: instance_object.0,
                            })?
                            .instance
                            .set_global_export(&export_name, converted);
                        if let Err(error) = set_result {
                            return Err(self.throw_wasm_error(
                                classify_wasm_error(&error),
                                error.to_string(),
                                write_label.clone(),
                            ));
                        }
                        if let Some(inst) = self.wasm_runtime.instances.get_mut(&instance_object) {
                            inst.label = inst.label.join(&write_label);
                        }
                        if let Some(rec) = self.wasm_runtime.globals.get_mut(&global_obj) {
                            rec.label = rec.label.join(&write_label);
                        }
                        if write_label != Label::Public {
                            self.join_object_mutation_label(instance_object, &write_label)?;
                        }
                    }
                }
                if write_label != Label::Public {
                    self.join_object_mutation_label(global_obj, &write_label)?;
                }
                Ok(Value::Undefined)
            }
            other => Err(InterpreterError::InternalError {
                details: format!("unknown WebAssembly method '{other}'"),
            }),
        }
    }
}
