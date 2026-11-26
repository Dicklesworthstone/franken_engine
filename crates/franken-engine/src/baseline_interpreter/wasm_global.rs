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

use super::*;
use crate::wasm_runtime_lane::numeric::{
    WasmNumericLimits, WasmNumericVm, WasmNumericVmError, WasmOwnedNumericInstance, WasmStateError,
};
use crate::wasm_runtime_lane::{WasmBoundaryValue, WasmValueType};

const WASM_PAGE_BYTES: usize = 65_536;
const WASM_MAX_PAGES: u32 = 65_536;
const WASM_HANDLE_BASE_BYTES: u64 = 128;

/// Constructors exposed on the `WebAssembly` global via `BuiltinFunctionKind::WebAssemblyConstructor`.
pub(super) const WASM_CONSTRUCTORS: [&str; 7] = [
    "Module",
    "Instance",
    "Memory",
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
    pub(super) global: Option<ObjectId>,
    pub(super) compile_error: Option<ObjectId>,
    pub(super) link_error: Option<ObjectId>,
    pub(super) runtime_error: Option<ObjectId>,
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
    pub(super) global_objects: Vec<ObjectId>,
    label: Label,
}

#[derive(Debug, Clone)]
pub(super) enum WasmMemoryBacking {
    Standalone {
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
    pub(super) modules: BTreeMap<ObjectId, WasmModuleRecord>,
    pub(super) instances: BTreeMap<ObjectId, WasmInstanceRecord>,
    pub(super) memories: BTreeMap<ObjectId, WasmMemoryRecord>,
    pub(super) globals: BTreeMap<ObjectId, WasmGlobalRecord>,
}

impl WasmRuntimeState {
    pub(super) fn clear(&mut self) {
        self.global_object = None;
        self.prototypes = WasmPrototypes::default();
        self.modules.clear();
        self.instances.clear();
        self.memories.clear();
        self.globals.clear();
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
        let global_bytes = (self.globals.len() as u64).saturating_mul(WASM_HANDLE_BASE_BYTES);
        module_bytes
            .saturating_add(instance_bytes)
            .saturating_add(memory_bytes)
            .saturating_add(global_bytes)
    }

    pub(super) fn gc_root_objects(&self) -> Vec<ObjectId> {
        let mut roots = Vec::new();
        for id in [
            self.global_object,
            self.prototypes.module,
            self.prototypes.instance,
            self.prototypes.memory,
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
            "Global.prototype.getValue" | "Global.prototype.setValue" | "Global.prototype.valueOf",
        ) => "WebAssembly.Global.prototype",
        _ => "WebAssembly",
    }
}

fn bigint_decimal_to_i64_wrapping(digits: &str) -> Option<i64> {
    let trimmed = digits.trim();
    if trimmed.is_empty() {
        return None;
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

        if let Some(target_wasm) = target_wasm {
            for (name, ctor_val) in [
                ("Module", module_ctor),
                ("Instance", instance_ctor),
                ("Memory", memory_ctor),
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
    ) -> Result<Value, InterpreterError> {
        if let Some(thrown) = self.pending_exception.take() {
            self.pending_exception_label = Label::Public;
            return Ok(thrown);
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
        Ok(Value::Object(error_id))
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

    fn wasm_to_int32(&mut self, value: &Value) -> Result<i32, InterpreterError> {
        if matches!(value, Value::Symbol(_) | Value::BigInt(_)) {
            return Err(InterpreterError::TypeError {
                expected: "Number for wasm i32 parameter".to_string(),
                got: value.type_name().to_string(),
            });
        }
        let num = self.value_to_number_raw(value);
        if !num.is_finite() || num == 0.0 {
            return Ok(0);
        }
        let int_val = num.trunc().rem_euclid(4_294_967_296.0);
        let u32_val = int_val as u32;
        Ok(u32_val as i32)
    }

    fn wasm_to_number(&self, value: &Value) -> Result<f64, InterpreterError> {
        if matches!(value, Value::Symbol(_) | Value::BigInt(_)) {
            return Err(InterpreterError::TypeError {
                expected: "Number for wasm floating-point parameter".to_string(),
                got: value.type_name().to_string(),
            });
        }
        Ok(self.value_to_number_raw(value))
    }

    fn value_to_number_raw(&self, value: &Value) -> f64 {
        match value {
            Value::Undefined => f64::NAN,
            Value::Null => 0.0,
            Value::Bool(b) => {
                if *b {
                    1.0
                } else {
                    0.0
                }
            }
            Value::Int(i) => *i as f64,
            Value::Float(f) => f.inner(),
            Value::Str(s) => {
                let trimmed = s.as_utf8_projection();
                let trimmed = trimmed.trim();
                if trimmed.is_empty() {
                    0.0
                } else if trimmed == "Infinity" || trimmed == "+Infinity" {
                    f64::INFINITY
                } else if trimmed == "-Infinity" {
                    f64::NEG_INFINITY
                } else {
                    trimmed.parse::<f64>().unwrap_or(f64::NAN)
                }
            }
            _ => f64::NAN,
        }
    }

    fn js_value_to_wasm(
        &mut self,
        value: &Value,
        ty: WasmValueType,
    ) -> Result<WasmBoundaryValue, InterpreterError> {
        match ty {
            WasmValueType::I32 => Ok(WasmBoundaryValue::I32(self.wasm_to_int32(value)?)),
            WasmValueType::I64 => match value {
                Value::BigInt(digits) => {
                    let parsed = bigint_decimal_to_i64_wrapping(digits).ok_or_else(|| {
                        InterpreterError::TypeError {
                            expected: "BigInt for wasm i64".to_string(),
                            got: digits.to_string(),
                        }
                    })?;
                    Ok(WasmBoundaryValue::I64(parsed))
                }
                _ => Err(InterpreterError::TypeError {
                    expected: "BigInt for wasm i64 parameter".to_string(),
                    got: value.type_name().to_string(),
                }),
            },
            WasmValueType::F32 => {
                let n = self.wasm_to_number(value)?;
                Ok(WasmBoundaryValue::F32Bits((n as f32).to_bits()))
            }
            WasmValueType::F64 => {
                let n = self.wasm_to_number(value)?;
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
        if !matches!(import_obj, Value::Undefined | Value::Object(_)) {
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

        let owned_instance = match Arc::clone(&vm).instantiate_owned() {
            Ok(instance) => instance,
            Err(error) => {
                if matches!(error, WasmNumericVmError::InstructionBudgetExceeded { .. }) {
                    return Err(InterpreterError::BudgetExhausted {
                        executed: self.config.instruction_budget,
                        budget: self.config.instruction_budget,
                    });
                }
                let kind = classify_wasm_error(&error);
                return Err(self.throw_wasm_error(kind, error.to_string(), label));
            }
        };

        if let Some(start_exec) = owned_instance.start_execution() {
            self.charge_wasm_instructions(start_exec.instructions_executed)?;
        }

        let instance_proto = prototype_override
            .or(self.wasm_runtime.prototypes.instance)
            .unwrap_or(self.ensure_builtin_prototype("Object")?);
        let instance_obj = self.alloc_object_with_prototype(Some(instance_proto))?;
        let exports_obj = self.alloc_object_with_prototype(None)?;

        let mut memory_export: Option<(String, ObjectId)> = None;
        let mut global_objects = Vec::new();
        let descriptors = vm.export_descriptors();

        for desc in &descriptors {
            let export_val = match desc.kind {
                "function" => Value::BuiltinFunction(BuiltinFunction::wasm_export_call(
                    &desc.name,
                    instance_obj,
                )),
                "memory" => {
                    let mem_bytes = owned_instance.memory_export(&desc.name).unwrap_or_default();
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
                    self.apply_memory_component_delta(prev_bytes, next_bytes)?;
                    if label != Label::Public {
                        self.join_object_mutation_label(mem_obj, &label)?;
                    }
                    memory_export = Some((desc.name.clone(), mem_obj));
                    Value::Object(mem_obj)
                }
                "global" => {
                    let global_proto = self
                        .wasm_runtime
                        .prototypes
                        .global
                        .unwrap_or(self.ensure_builtin_prototype("Object")?);
                    let global_obj = self.alloc_object_with_prototype(Some(global_proto))?;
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
                    self.apply_memory_component_delta(prev_bytes, next_bytes)?;
                    if label != Label::Public {
                        self.join_object_mutation_label(global_obj, &label)?;
                    }
                    global_objects.push(global_obj);
                    Value::Object(global_obj)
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

        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.instances.insert(
            instance_obj,
            WasmInstanceRecord {
                instance: owned_instance,
                module_object: module_obj,
                exports_object: exports_obj,
                memory_export,
                global_objects,
                label: label.clone(),
            },
        );
        let next_bytes = self.wasm_runtime_memory_bytes();
        if let Err(error) = self.apply_memory_component_delta(prev_bytes, next_bytes) {
            self.wasm_runtime.instances.remove(&instance_obj);
            return Err(error);
        }

        if label != Label::Public {
            self.join_object_mutation_label(instance_obj, &label)?;
            self.join_object_mutation_label(exports_obj, &label)?;
        }
        Ok((instance_obj, label))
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

        let active_buf = if existing_len == Some(wasm_bytes.len()) {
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

        let (signature, instance_label) = {
            let record = self
                .wasm_runtime
                .instances
                .get(&instance_obj)
                .ok_or(InterpreterError::ObjectNotFound { id: instance_obj.0 })?;
            let sig = record
                .instance
                .vm()
                .export_function_signature(&export_name)
                .ok_or_else(|| InterpreterError::TypeError {
                    expected: "exported wasm function".to_string(),
                    got: export_name.clone(),
                })?;
            (sig, record.label.clone())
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
            wasm_args.push(self.js_value_to_wasm(&js_arg, param_ty)?);
        }

        // Sync any JS mutations made to `instance.exports.memory.buffer` into Wasm linear memory.
        let mem_in_label = self.sync_instance_memory_js_to_wasm(instance_obj)?;
        call_label = call_label.join(&mem_in_label);

        let prev_bytes = self.wasm_runtime_memory_bytes();
        let exec_result = {
            let record = self
                .wasm_runtime
                .instances
                .get_mut(&instance_obj)
                .ok_or(InterpreterError::ObjectNotFound { id: instance_obj.0 })?;
            record.label = record.label.join(&call_label);
            record.instance.call_export(&export_name, &wasm_args)
        };
        let next_bytes = self.wasm_runtime_memory_bytes();
        self.apply_memory_component_delta(prev_bytes, next_bytes)?;

        // Sync Wasm memory writes back to JS even if a trap occurred (per Wasm spec,
        // completed stores before a trap remain visible).
        let _ = self.sync_instance_memory_wasm_to_js(instance_obj, &call_label)?;
        if call_label != Label::Public {
            self.join_object_mutation_label(instance_obj, &call_label)?;
            if let Some(rec) = self.wasm_runtime.instances.get(&instance_obj) {
                let global_objs = rec.global_objects.clone();
                for g_obj in global_objs {
                    if let Some(g_rec) = self.wasm_runtime.globals.get_mut(&g_obj) {
                        g_rec.label = g_rec.label.join(&call_label);
                    }
                    self.join_object_mutation_label(g_obj, &call_label)?;
                }
            }
        }

        let execution = match exec_result {
            Ok(exec) => exec,
            Err(error) => {
                if matches!(error, WasmNumericVmError::InstructionBudgetExceeded { .. }) {
                    return Err(InterpreterError::BudgetExhausted {
                        executed: self.config.instruction_budget,
                        budget: self.config.instruction_budget,
                    });
                }
                let kind = classify_wasm_error(&error);
                return Err(self.throw_wasm_error(kind, error.to_string(), call_label));
            }
        };

        self.charge_wasm_instructions(execution.instructions_executed)?;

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
                let message = match self.builtin_arg(args, 0)? {
                    None | Some(Value::Undefined) => String::new(),
                    Some(v) => self.value_to_string(&v),
                };
                let err_id = self.alloc_wasm_error_object(kind, message, Some(prototype))?;
                if arg_label != Label::Public {
                    self.join_object_mutation_label(err_id, &arg_label)?;
                    self.join_into_pending_hostcall_result_label(Some(arg_label))?;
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
                let arg_label = self.join_arg_range_label(args)?;
                let message = match self.builtin_arg(args, 0)? {
                    None | Some(Value::Undefined) => String::new(),
                    Some(v) => self.value_to_string(&v),
                };
                let err_id = self.alloc_wasm_error_object(kind, message, None)?;
                if arg_label != Label::Public {
                    self.join_object_mutation_label(err_id, &arg_label)?;
                    self.join_into_pending_hostcall_result_label(Some(arg_label))?;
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
        if !matches!(desc, Value::Object(_)) {
            return Err(InterpreterError::TypeError {
                expected: "MemoryDescriptor object".to_string(),
                got: desc.type_name().to_string(),
            });
        }
        let initial_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("initial")),
        )?;
        let initial_num = self.wasm_to_number(&initial_val)?;
        if !initial_num.is_finite() || initial_num < 0.0 || initial_num > f64::from(WASM_MAX_PAGES)
        {
            return Err(InterpreterError::RangeError {
                message: format!("WebAssembly.Memory initial pages {initial_num} out of range"),
            });
        }
        let initial = initial_num as u32;

        let max_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("maximum")),
        )?;
        let maximum = if matches!(max_val, Value::Undefined) {
            WASM_MAX_PAGES
        } else {
            let max_num = self.wasm_to_number(&max_val)?;
            if !max_num.is_finite() || max_num < 0.0 || max_num > f64::from(WASM_MAX_PAGES) {
                return Err(InterpreterError::RangeError {
                    message: format!("WebAssembly.Memory maximum pages {max_num} out of range"),
                });
            }
            let max_pages = max_num as u32;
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
        let label = arg_label.join(&self.wasm_observe_input_label(&desc));
        let buf_obj = self.alloc_array_buffer_object(byte_len)?;
        let mem_obj = self.alloc_object_with_prototype(Some(prototype))?;
        let prev_bytes = self.wasm_runtime_memory_bytes();
        self.wasm_runtime.memories.insert(
            mem_obj,
            WasmMemoryRecord {
                backing: WasmMemoryBacking::Standalone {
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

    fn construct_wasm_global(
        &mut self,
        module: &Ir3Module,
        args: RegRange,
        prototype: ObjectId,
        arg_label: &Label,
    ) -> Result<Value, InterpreterError> {
        let desc = self.builtin_arg(args, 0)?.unwrap_or(Value::Undefined);
        if !matches!(desc, Value::Object(_)) {
            return Err(InterpreterError::TypeError {
                expected: "GlobalDescriptor object".to_string(),
                got: desc.type_name().to_string(),
            });
        }
        let type_val = self.get_v(
            module,
            &desc,
            &RuntimePropertyKey::String(JsString::from("value")),
        )?;
        let type_str = self.value_to_string(&type_val);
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
        let mutable = mutable_val.is_truthy();

        let init_arg = self.builtin_arg(args, 1)?.unwrap_or(Value::Undefined);
        let initial_value = if matches!(init_arg, Value::Undefined) {
            match value_type {
                WasmValueType::I32 => WasmBoundaryValue::I32(0),
                WasmValueType::I64 => WasmBoundaryValue::I64(0),
                WasmValueType::F32 => WasmBoundaryValue::F32Bits(0),
                WasmValueType::F64 => WasmBoundaryValue::F64Bits(0),
            }
        } else {
            self.js_value_to_wasm(&init_arg, value_type)?
        };

        let label = arg_label
            .join(&self.wasm_observe_input_label(&desc))
            .join(&self.wasm_observe_input_label(&init_arg));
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
                let wasm_obj = match receiver {
                    Some(Value::Object(id)) => id,
                    _ => match self.wasm_runtime.global_object {
                        Some(id) => id,
                        None => return Ok(Value::Undefined),
                    },
                };
                self.materialize_webassembly_constructors(Some(wasm_obj))?;
                let key = RuntimePropertyKey::String(JsString::from(ctor_name));
                let val = self
                    .heap
                    .get(wasm_obj.0 as usize)
                    .and_then(|o| o.own_runtime_property_value(&key))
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
                            out_label,
                        )?;
                        Ok(Value::Promise(promise.0))
                    }
                    Err(error) => {
                        let reason = self.wasm_error_to_rejection_value(error, &input_label)?;
                        let promise = self.create_rejected_promise(
                            Self::value_to_js_value(&reason),
                            input_label,
                        )?;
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
                            out_label,
                        )?;
                        Ok(Value::Promise(promise.0))
                    }
                    Err(error) => {
                        let reason = self.wasm_error_to_rejection_value(error, &input_label)?;
                        let promise = self.create_rejected_promise(
                            Self::value_to_js_value(&reason),
                            input_label,
                        )?;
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
                let out_label = label
                    .join(&rec_label)
                    .join(&self.wasm_observe_input_label(&receiver));
                let buf_obj = match backing {
                    WasmMemoryBacking::Standalone { buffer_object, .. } => buffer_object,
                    WasmMemoryBacking::InstanceBacked {
                        instance_object,
                        buffer_object,
                        ..
                    } => self
                        .sync_instance_memory_wasm_to_js(instance_object, &out_label)?
                        .unwrap_or(buffer_object),
                };
                if out_label != Label::Public {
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
                let delta_num = self.wasm_to_number(&delta_val)?;
                if !delta_num.is_finite()
                    || delta_num < 0.0
                    || delta_num > f64::from(WASM_MAX_PAGES)
                {
                    return Err(InterpreterError::RangeError {
                        message: format!("WebAssembly.Memory.grow delta {delta_num} out of range"),
                    });
                }
                let delta = delta_num as u32;
                let out_label = label.join(&self.wasm_observe_input_label(&receiver));
                let backing = self
                    .wasm_runtime
                    .memories
                    .get(&mem_obj)
                    .ok_or(InterpreterError::ObjectNotFound { id: mem_obj.0 })?
                    .backing
                    .clone();
                let old_pages = match backing {
                    WasmMemoryBacking::Standalone {
                        max_pages,
                        buffer_object,
                    } => {
                        let old_bytes = self
                            .with_array_buffer_bytes(buffer_object, <[u8]>::to_vec)
                            .unwrap_or_default();
                        let old_pages = (old_bytes.len() / WASM_PAGE_BYTES) as u32;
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
                        let new_buf = self.alloc_array_buffer_object(new_byte_len)?;
                        if !old_bytes.is_empty() {
                            self.with_array_buffer_bytes_mut(new_buf, |backing| {
                                backing[..old_bytes.len()].copy_from_slice(&old_bytes);
                            })?;
                        }
                        let _ = self.detach_array_buffer(buffer_object);
                        if let Some(rec) = self.wasm_runtime.memories.get_mut(&mem_obj) {
                            rec.label = rec.label.join(&out_label);
                            if let WasmMemoryBacking::Standalone { buffer_object, .. } =
                                &mut rec.backing
                            {
                                *buffer_object = new_buf;
                            }
                        }
                        if out_label != Label::Public {
                            self.join_object_mutation_label(new_buf, &out_label)?;
                            self.join_binary_storage_label(new_buf, &out_label)?;
                        }
                        old_pages as i32
                    }
                    WasmMemoryBacking::InstanceBacked {
                        instance_object,
                        export_name,
                        ..
                    } => {
                        let _ = self.sync_instance_memory_js_to_wasm(instance_object)?;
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
                        let _ =
                            self.sync_instance_memory_wasm_to_js(instance_object, &out_label)?;
                        old_pages
                    }
                };
                if out_label != Label::Public {
                    self.join_into_pending_hostcall_result_label(Some(out_label))?;
                }
                Ok(Value::Int(i64::from(old_pages)))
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
                let write_label = label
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
                let converted = self.js_value_to_wasm(&next_js, value_type)?;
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
                        if let Some(inst) = self.wasm_runtime.instances.get_mut(&instance_object) {
                            inst.label = inst.label.join(&write_label);
                            inst.instance
                                .set_global_export(&export_name, converted)
                                .map_err(|error| {
                                    self.throw_wasm_error(
                                        classify_wasm_error(&error),
                                        error.to_string(),
                                        write_label.clone(),
                                    )
                                })?;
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
