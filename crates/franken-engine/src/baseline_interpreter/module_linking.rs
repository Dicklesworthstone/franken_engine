//! SourceTextModule linking without evaluating dependency bodies.
//!
//! IR3 retains static requests, immutable import declarations, explicit export
//! identities and namespace re-export markers. Read those declarations from
//! lowering's side-effect-free instruction sequences, without interpreting
//! guest operations or changing the serialized IR schema.

use super::*;
use crate::ir_contract::Reg;

#[derive(Clone, Copy)]
enum LinkValue {
    String(u32),
    Namespace(usize),
    Binding { request: usize, name: u32 },
}

struct LinkRequest {
    specifier: u32,
    instruction: usize,
}

struct LinkImport {
    local: u32,
    request: usize,
    /// None denotes the namespace binding of an explicit namespace re-export.
    name: Option<u32>,
}

struct PreparedLinkDependency {
    specifier: String,
    /// Native facades remain opaque even after a cached getter failure.
    source: bool,
    delivered: Option<crate::module_resolver::SharedResolutionOutcome>,
}

#[derive(Default)]
struct ModuleLinkage {
    requests: Vec<LinkRequest>,
    imports: Vec<LinkImport>,
    stars: Vec<usize>,
}

impl InterpreterCore {
    /// Revalidation belongs only to the admitted literal at this instruction.
    /// Raw IR may jump over a LoadStr or overwrite a specifier register, so
    /// owner/phase checks alone cannot establish the request's identity.
    pub(super) fn static_import_is_prelinked(
        &self,
        module: &Ir3Module,
        runtime_specifier: Option<&str>,
    ) -> bool {
        if self.current_module_specifier.as_deref() != Some(module.header.source_label.as_str())
            || !self
                .module_state
                .modules
                .get(&module.header.source_label)
                .is_some_and(|record| record.linkage_complete)
        {
            return false;
        }
        let Some(Ir3Instruction::ImportModule { specifier, .. }) = module.instructions.get(self.ip)
        else {
            return false;
        };
        let Some(previous_ip) = self.ip.checked_sub(1) else {
            return false;
        };
        let Some(Ir3Instruction::LoadStr { dst, pool_index }) =
            module.instructions.get(previous_ip)
        else {
            return false;
        };
        if dst != specifier || *specifier >= self.config.max_registers {
            return false;
        }
        let Some(expected) = module.constant_pool.get(*pool_index as usize) else {
            return false;
        };
        if runtime_specifier.is_some_and(|requested| expected.as_str() != Some(requested)) {
            return false;
        }
        let Some(register) = self.register_base.checked_add(*specifier as usize) else {
            return false;
        };
        matches!(
            self.registers.get(register),
            Some(Value::Str(actual)) if actual == expected
        )
    }

    fn module_linkage_error(module: &Ir3Module, detail: &str) -> InterpreterError {
        InterpreterError::ModuleLoweringFailed {
            specifier: module.header.source_label.clone(),
            error: detail.to_string(),
        }
    }

    fn linkage_string(module: &Ir3Module, index: u32) -> Result<&JsString, InterpreterError> {
        module.constant_pool.get(index as usize).ok_or_else(|| {
            Self::module_linkage_error(
                module,
                "static module declaration has an invalid string index",
            )
        })
    }

    /// Propagate only literals and namespace/binding identities through the
    /// declaration instructions emitted by lowering. Every other operation
    /// invalidates the temporary interpretation. An ordinary namespace read
    /// does not require an export: only initialization of a declared Import
    /// binding makes that read a linkage requirement.
    fn extract_module_linkage(
        &mut self,
        module: &Ir3Module,
    ) -> Result<Option<ModuleLinkage>, InterpreterError> {
        const LINKAGE_SCAN_INSTRUCTIONS_PER_WORK_UNIT: usize = 64;
        let mut linkage = ModuleLinkage::default();
        let mut registers = BTreeMap::<Reg, LinkValue>::new();
        let mut bindings = BTreeMap::<u32, LinkValue>::new();
        let mut imports = BTreeSet::<u32>::new();
        for (index, instruction) in module.instructions.iter().enumerate() {
            if index.is_multiple_of(LINKAGE_SCAN_INSTRUCTIONS_PER_WORK_UNIT) {
                self.json_charge_work()?;
            }
            match instruction {
                Ir3Instruction::LoadStr { dst, pool_index } => {
                    Self::linkage_string(module, *pool_index)?;
                    registers.insert(*dst, LinkValue::String(*pool_index));
                }
                Ir3Instruction::Move { dst, src } => {
                    let value = registers.get(src).copied();
                    registers.remove(dst);
                    if let Some(value) = value {
                        registers.insert(*dst, value);
                    }
                }
                Ir3Instruction::ImportModule { specifier, dst, .. } => {
                    // Source lowering always emits this adjacent pair. Other
                    // public-IR operand shapes keep runtime admission rather
                    // than receiving one preparation check and another initial
                    // check when the phase selector cannot prove the pair.
                    let previous = index
                        .checked_sub(1)
                        .and_then(|previous| module.instructions.get(previous));
                    if !matches!(previous,
                        Some(Ir3Instruction::LoadStr { dst: literal, .. })
                            if literal == specifier)
                    {
                        return Ok(None);
                    }
                    let Some(LinkValue::String(specifier)) = registers.get(specifier).copied()
                    else {
                        // Source lowering retains a literal for every static
                        // request. Public raw IR also permits a runtime string
                        // register; that entry must keep its existing execution
                        // path, without claiming admission of an unknown edge.
                        return Ok(None);
                    };
                    let request = linkage.requests.len();
                    linkage.requests.push(LinkRequest {
                        specifier,
                        instruction: index,
                    });
                    registers.insert(*dst, LinkValue::Namespace(request));
                }
                Ir3Instruction::DeclareBinding {
                    name_pool_index,
                    kind,
                } => {
                    bindings.remove(name_pool_index);
                    if BindingKind::from_u8(*kind)? == BindingKind::Import {
                        imports.insert(*name_pool_index);
                    } else {
                        imports.remove(name_pool_index);
                    }
                }
                Ir3Instruction::LoadScoped {
                    dst,
                    name_pool_index,
                } => {
                    registers.remove(dst);
                    if let Some(value) = bindings.get(name_pool_index).copied() {
                        registers.insert(*dst, value);
                    }
                }
                Ir3Instruction::InitBinding {
                    name_pool_index,
                    src,
                }
                | Ir3Instruction::StoreScoped {
                    name_pool_index,
                    src,
                } => {
                    bindings.remove(name_pool_index);
                    if let Some(value) = registers.get(src).copied() {
                        bindings.insert(*name_pool_index, value);
                        if imports.contains(name_pool_index)
                            && let LinkValue::Binding { request, name } = value
                        {
                            linkage.imports.push(LinkImport {
                                local: *name_pool_index,
                                request,
                                name: Some(name),
                            });
                        }
                    }
                }
                Ir3Instruction::GetProperty { obj, key, dst } => {
                    let value = match (registers.get(obj).copied(), registers.get(key).copied()) {
                        (Some(LinkValue::Namespace(request)), Some(LinkValue::String(name))) => {
                            Some(LinkValue::Binding { request, name })
                        }
                        _ => None,
                    };
                    registers.remove(dst);
                    if let Some(value) = value {
                        registers.insert(*dst, value);
                    }
                }
                Ir3Instruction::GetPropertyStatic {
                    obj,
                    key_pool_index,
                    dst,
                } => {
                    let value = match registers.get(obj).copied() {
                        Some(LinkValue::Namespace(request)) => Some(LinkValue::Binding {
                            request,
                            name: *key_pool_index,
                        }),
                        _ => None,
                    };
                    registers.remove(dst);
                    if let Some(value) = value {
                        registers.insert(*dst, value);
                    }
                }
                Ir3Instruction::ExportBinding {
                    local_name_pool_index: Some(local),
                    namespace_reexport: true,
                    ..
                } => {
                    let Some(LinkValue::Namespace(request)) = bindings.get(local).copied() else {
                        return Err(Self::module_linkage_error(
                            module,
                            "namespace re-export has no static module origin",
                        ));
                    };
                    linkage.imports.push(LinkImport {
                        local: *local,
                        request,
                        name: None,
                    });
                }
                Ir3Instruction::ExportBinding { .. } => {}
                Ir3Instruction::HostCall {
                    capability,
                    args,
                    dst,
                } if capability.0 == crate::lowering_pipeline::MODULE_EXPORT_STAR_HOSTCALL => {
                    let Some(LinkValue::Namespace(request)) = registers.get(&args.start).copied()
                    else {
                        return Err(Self::module_linkage_error(
                            module,
                            "star re-export has no static module origin",
                        ));
                    };
                    if args.count != 1 {
                        return Err(Self::module_linkage_error(
                            module,
                            "invalid star re-export arity",
                        ));
                    }
                    linkage.stars.push(request);
                    registers.remove(dst);
                }
                Ir3Instruction::LoadUndefined { dst }
                | Ir3Instruction::LoadNull { dst }
                | Ir3Instruction::LoadBool { dst, .. }
                | Ir3Instruction::LoadInt { dst, .. }
                | Ir3Instruction::LoadFloat { dst, .. }
                | Ir3Instruction::LoadBigInt { dst, .. } => {
                    registers.remove(dst);
                }
                _ => {
                    registers.clear();
                    bindings.clear();
                }
            }
        }
        Ok(Some(linkage))
    }

    fn reserve_module_link_key(
        &mut self,
        key: &str,
        temporary_bytes: &mut u64,
    ) -> Result<(), InterpreterError> {
        // Pending work, visited identity and validation order retain up to
        // three copies. Include map/vector capacity before cloning keys.
        let bytes = Self::estimate_string_bytes(key)
            .saturating_add(128)
            .saturating_mul(3);
        self.json_reserve_temporary(bytes)?;
        *temporary_bytes = temporary_bytes.saturating_add(bytes);
        Ok(())
    }

    /// CommonJS must not execute even the first synchronous sibling of an
    /// async module. Walk only static edges already authorized by linking,
    /// including re-exports, and leave the module cache unpoisoned on refusal.
    pub(super) fn check_synchronous_require(&mut self, root: &str) -> Result<(), InterpreterError> {
        let record = &self.module_state.modules[root];
        let asynchronous = match record.require_async {
            Some(value) => value,
            None if matches!(record.status, ModuleRuntimeStatus::AsyncEvaluating) => true,
            None if record.static_dependencies.is_empty() => false,
            None => self.static_graph_requires_await(root)?,
        };
        if asynchronous {
            return Err(self.throw_module_error_with_code(
                "Error",
                "require() cannot be used on an ESM graph with top-level await. Use import() instead.".to_owned(),
                "ERR_REQUIRE_ASYNC_MODULE",
            ));
        }
        Ok(())
    }

    fn static_graph_requires_await(&mut self, root: &str) -> Result<bool, InterpreterError> {
        let mut temporary_bytes = 0;
        self.reserve_module_link_key(root, &mut temporary_bytes)?;
        let mut visited = BTreeSet::from([root.to_owned()]);
        let mut pending = vec![root.to_owned()];
        let mut complete = true;
        let result = (|| -> Result<bool, InterpreterError> {
            while let Some(current) = pending.pop() {
                self.json_charge_work()?;
                let record = self.module_state.modules.get(&current).ok_or_else(|| {
                    InterpreterError::ModuleEvaluationFailed {
                        specifier: current.clone(),
                        reason: "linked dependency missing during synchronous require".to_owned(),
                    }
                })?;
                if matches!(record.status, ModuleRuntimeStatus::AsyncEvaluating)
                    || record.require_async == Some(true)
                {
                    return Ok(true);
                }
                if record.require_async == Some(false) {
                    continue;
                }
                complete &= record.linkage_complete && !record.linkage_opaque;
                self.enqueue_static_dependencies(
                    &current,
                    &mut visited,
                    &mut pending,
                    &mut temporary_bytes,
                )?;
            }
            Ok(false)
        })();
        drop(pending);
        drop(visited);
        self.json_release_temporary(temporary_bytes);
        let asynchronous = result?;
        // A witness of asynchrony is sufficient. A negative answer is reusable
        // only for a closed graph. A cycle never certifies itself on entry.
        if (asynchronous || complete)
            && let Some(record) = self.module_state.modules.get_mut(root)
        {
            record.require_async = Some(asynchronous);
        }
        Ok(asynchronous)
    }

    /// Both the import flow bound and synchronous require walk these edges.
    /// Charge the two owned keys only for previously unseen dependencies.
    pub(super) fn enqueue_static_dependencies(
        &mut self,
        current: &str,
        visited: &mut BTreeSet<String>,
        pending: &mut Vec<String>,
        temporary_bytes: &mut u64,
    ) -> Result<(), InterpreterError> {
        let bytes = self.module_state.modules[current]
            .static_dependencies
            .iter()
            .filter(|dep| !visited.contains(dep.as_str()))
            .fold(0u64, |sum, dep| {
                sum.saturating_add(
                    Self::estimate_string_bytes(dep)
                        .saturating_add(128)
                        .saturating_mul(2),
                )
            });
        if bytes != 0 {
            self.json_reserve_temporary(bytes)?;
            *temporary_bytes = temporary_bytes.saturating_add(bytes);
            for dep in &self.module_state.modules[current].static_dependencies {
                if !visited.contains(dep.as_str()) {
                    visited.insert(dep.clone());
                    pending.push(dep.clone());
                }
            }
        }
        Ok(())
    }

    /// Prepare the complete graph before validating required exports against
    /// defining binding identities. Both graph discovery and ResolveExport
    /// are iterative, so source-controlled depth cannot exhaust the Rust stack.
    pub(super) fn link_module_graph(
        &mut self,
        module: &Ir3Module,
        root: &str,
    ) -> Result<(), InterpreterError> {
        if self
            .module_state
            .modules
            .get(root)
            .is_some_and(|record| record.linkage_complete || record.linkage_opaque)
        {
            return Ok(());
        }
        if !module
            .instructions
            .iter()
            .any(|instruction| matches!(instruction, Ir3Instruction::ImportModule { .. }))
        {
            if let Some(record) = self.module_state.modules.get_mut(root) {
                record.static_dependencies_recorded = true;
                record.linkage_complete = true;
            }
            return Ok(());
        }
        let previous = self.current_module_specifier.clone();
        let previous_ip = self.ip;
        let mut temporary_bytes = 0u64;
        self.reserve_module_link_key(root, &mut temporary_bytes)?;
        let mut pending = vec![(root.to_string(), false)];
        let mut visited = BTreeSet::new();
        let mut order = Vec::new();
        let mut deferred_flow_bounds = Vec::<(String, Label)>::new();
        let outcome = (|| {
            while let Some((specifier, exiting)) = pending.pop() {
                self.json_charge_work()?;
                if exiting {
                    order.push(specifier);
                    continue;
                }
                if !visited.insert(specifier.clone()) {
                    continue;
                }
                let Some(record) = self.module_state.modules.get(&specifier) else {
                    return Err(Self::module_linkage_error(
                        module,
                        "linking lost a prepared module record",
                    ));
                };
                if record.linkage_complete
                    || record.linkage_opaque
                    || matches!(
                        record.status,
                        ModuleRuntimeStatus::Unlinked { commonjs: true }
                            | ModuleRuntimeStatus::Linked { .. }
                            | ModuleRuntimeStatus::LinkedNative
                            | ModuleRuntimeStatus::LinkedWasm
                            | ModuleRuntimeStatus::Evaluated
                            | ModuleRuntimeStatus::AsyncEvaluating
                    )
                {
                    continue;
                }
                let program = record.compiled_module.clone().ok_or_else(|| {
                    Self::module_linkage_error(
                        module,
                        "linking requires a retained executable program",
                    )
                })?;
                self.current_module_specifier = Some(specifier.clone());
                let scan_bytes = program.constant_pool.iter().fold(
                    (program.instructions.len() as u64).saturating_mul(256),
                    |total, name| {
                        total.saturating_add(Self::estimate_js_string_bytes(name).saturating_mul(4))
                    },
                );
                self.json_reserve_temporary(scan_bytes)?;
                let scan: Result<bool, InterpreterError> = (|| {
                    let Some(linkage) = self.extract_module_linkage(&program)? else {
                        return Ok(false);
                    };
                    let mut targets = Vec::with_capacity(linkage.requests.len());
                    for request in &linkage.requests {
                        self.ip = request.instruction;
                        let requested = Self::linkage_string(&program, request.specifier)?;
                        let Ir3Instruction::ImportModule {
                            import_attributes, ..
                        } = &program.instructions[request.instruction]
                        else {
                            unreachable!("link requests come from ImportModule")
                        };
                        let target = self.prepare_static_module_dependency(
                            &program,
                            requested,
                            import_attributes,
                            &mut deferred_flow_bounds,
                            &mut temporary_bytes,
                        )?;
                        self.reserve_module_link_key(&target.specifier, &mut temporary_bytes)?;
                        targets.push(target);
                    }
                    for (request, target) in linkage.requests.iter().zip(targets.iter()) {
                        self.record_module_static_dependency(&specifier, &target.specifier)?;
                        if let Some(delivered) = target.delivered.as_ref() {
                            self.record_prelinked_delivered_import(
                                &specifier,
                                request.instruction,
                                delivered.clone(),
                            )?;
                        }
                    }
                    if let Some(record) = self.module_state.modules.get_mut(&specifier) {
                        record.static_dependencies_recorded = true;
                    }
                    for import in &linkage.imports {
                        let source = &targets[import.request].specifier;
                        let local = Self::linkage_string(&program, import.local)?.clone();
                        let origin = match import.name {
                            Some(name) => ModuleImportOrigin::Binding {
                                specifier: source.clone(),
                                name: Self::linkage_string(&program, name)?.clone(),
                            },
                            None => ModuleImportOrigin::Namespace {
                                specifier: source.clone(),
                            },
                        };
                        self.record_module_import_origin(&specifier, local, origin)?;
                    }
                    for request in &linkage.stars {
                        let source = &targets[*request].specifier;
                        if !self.module_state.modules[&specifier]
                            .star_sources
                            .contains(source)
                        {
                            self.apply_memory_component_delta(
                                0,
                                Self::module_star_source_bytes(source),
                            )?;
                            self.module_state
                                .modules
                                .get_mut(&specifier)
                                .expect("linking module exists")
                                .star_sources
                                .insert(source.clone());
                        }
                    }
                    // Validate in source-order DFS postorder, as module
                    // InitializeEnvironment follows its requested modules.
                    pending.push((specifier.clone(), true));
                    pending.extend(
                        targets
                            .into_iter()
                            .rev()
                            .filter(|target| target.source)
                            .map(|target| (target.specifier, false)),
                    );
                    Ok(true)
                })();
                self.json_release_temporary(scan_bytes);
                if !scan? {
                    if specifier != root {
                        return Err(Self::module_linkage_error(
                            &program,
                            "source dependency has no retained static request literal",
                        ));
                    }
                    // Extraction precedes every source admission for this
                    // entry. Retain an opaque boundary for source backedges,
                    // without admitting any of its computed runtime requests.
                    self.module_state
                        .modules
                        .get_mut(&specifier)
                        .expect("raw entry record remains present")
                        .linkage_opaque = true;
                    return Ok(());
                }
            }
            // Re-verify any bounded-import edge that hit an Unlinked static
            // ESM module before its static dependencies were scanned. Now that
            // discovery completed, every reachable module must satisfy the
            // bound strictly without deferral before any body evaluates.
            for (target_specifier, bound) in &deferred_flow_bounds {
                self.verify_cached_module_import_flow_bound(
                    module,
                    target_specifier,
                    bound,
                    false,
                )?;
            }
            // Every static declaration now exists, including cyclic barrels
            // and distinct paths to the same defining binding.
            for specifier in &order {
                self.current_module_specifier = Some(specifier.clone());
                self.validate_linked_module_imports(specifier)?;
            }
            // Do not mark a partly validated cycle as linked. If linking
            // fails, valid providers stay prepared for an independent import.
            for specifier in &order {
                if let Some(record) = self.module_state.modules.get_mut(specifier) {
                    record.linkage_complete = true;
                    if let ModuleRuntimeStatus::Unlinked { commonjs } = record.status {
                        record.status = ModuleRuntimeStatus::Linked { commonjs };
                    }
                }
            }
            Ok(())
        })();
        self.current_module_specifier = previous;
        self.ip = previous_ip;
        if outcome.is_err() {
            for specifier in &visited {
                if !self
                    .module_state
                    .modules
                    .get(specifier)
                    .is_some_and(|record| record.linkage_complete)
                {
                    self.clear_prelinked_delivered_imports(specifier);
                }
            }
        }
        drop(deferred_flow_bounds);
        drop(pending);
        drop(visited);
        drop(order);
        self.json_release_temporary(temporary_bytes);
        if let Err(error) = &outcome {
            self.fail_module_record(root, &error.to_string());
            if matches!(error, InterpreterError::UncaughtException { .. }) {
                self.cache_pending_module_exception(root)?;
            }
        }
        outcome
    }

    fn validate_linked_module_imports(&mut self, specifier: &str) -> Result<(), InterpreterError> {
        let record = &self.module_state.modules[specifier];
        let bytes = record
            .import_origins
            .iter()
            .fold(0u64, |total, (local, origin)| {
                total.saturating_add(Self::module_import_origin_entry_bytes(local, origin))
            });
        self.json_reserve_temporary(bytes)?;
        let origins = self.module_state.modules[specifier].import_origins.clone();
        let outcome = (|| {
            for origin in origins.values() {
                let ModuleImportOrigin::Binding {
                    specifier: source,
                    name,
                } = origin
                else {
                    continue;
                };
                let (resolution, ready) = self.resolve_module_export_for_linking(source, name)?;
                if !ready || matches!(resolution, ModuleExportResolution::Resolved(_)) {
                    continue;
                }
                let diagnostic_bytes = Self::estimate_string_bytes(source)
                    .saturating_add(Self::estimate_js_string_bytes(name).saturating_mul(4))
                    .saturating_add(192);
                self.json_reserve_temporary(diagnostic_bytes)?;
                let message = match resolution {
                    ModuleExportResolution::Missing => match self.missing_export(source, name) {
                        Ok(message) => message,
                        Err(refused) => {
                            self.json_release_temporary(diagnostic_bytes);
                            return Err(refused);
                        }
                    },
                    ModuleExportResolution::Ambiguous => format!(
                        "The requested module '{source}' has an ambiguous export named '{name}'"
                    ),
                    ModuleExportResolution::Resolved(_) => {
                        unreachable!("resolved imports returned")
                    }
                };
                let error = self.fail_module_with_syntax_error(specifier, message);
                self.json_release_temporary(diagnostic_bytes);
                if matches!(error, InterpreterError::UncaughtException { .. }) {
                    self.cache_pending_module_exception(specifier)?;
                }
                return Err(error);
            }
            Ok(())
        })();
        drop(origins);
        self.json_release_temporary(bytes);
        outcome
    }

    fn prepare_static_module_dependency(
        &mut self,
        module: &Ir3Module,
        specifier: &JsString,
        attributes: &ImportAttributes,
        deferred_flow_bounds: &mut Vec<(String, Label)>,
        temporary_bytes: &mut u64,
    ) -> Result<PreparedLinkDependency, InterpreterError> {
        let specifier = Self::utf8_module_specifier(specifier)?;
        check_hostcall_capability_gate(
            self,
            "module_load",
            u32::try_from(self.ip).unwrap_or(u32::MAX),
        )?;
        self.run_pre_import_hook(module, specifier)?;
        let delivered = self
            .module_resolver
            .as_ref()
            .map(|_| self.resolve_installed_module(specifier, ImportStyle::Import, attributes))
            .transpose()?;
        let import_bound = self.static_import_bound(module, specifier);
        if let Some(source) = delivered.as_ref()
            && let Some(native) = NativeBuiltinModule::from_record(&source.module.record)
        {
            // Pin the authenticated alias without creating provider values
            // or invoking property getters on an already mutated provider.
            self.prepare_native_module_identity(
                module,
                &source.module.record.id,
                source.module.content_hash,
            )?;
            return self
                .prepare_native_module_linkage(module, native)
                .map(|specifier| PreparedLinkDependency {
                    specifier,
                    source: false,
                    delivered,
                });
        }
        let resolved = match delivered.as_ref() {
            Some(source) => source.module.record.id.clone(),
            None => match self.resolve_module_specifier(specifier)? {
                package_resolution::ModuleResolutionTarget::File(path) => {
                    self.module_key_for_canonical_path(&path)
                }
                package_resolution::ModuleResolutionTarget::Native(native) => {
                    Self::check_module_import_attributes(
                        specifier,
                        ImportStyle::Import,
                        ModuleSyntax::EsModule,
                        attributes,
                    )?;
                    let descriptor = native.record(native.canonical_specifier());
                    if let Some(missing) = descriptor
                        .required_capabilities
                        .difference(&self.config.granted_capabilities)
                        .next()
                    {
                        return Err(InterpreterError::CapabilityDenied {
                            capability: missing.to_string(),
                        });
                    }
                    return self
                        .prepare_native_module_linkage(module, native)
                        .map(|specifier| PreparedLinkDependency {
                            specifier,
                            source: false,
                            delivered: None,
                        });
                }
            },
        };
        let outcome = self.load_module_resolved(
            module,
            &resolved,
            ModuleLoadKind::Link(attributes),
            import_bound.as_ref(),
            delivered.as_ref().map(|source| source.module.clone()),
        );
        if let Err(error) = outcome {
            if matches!(error, InterpreterError::UncaughtException { .. }) {
                self.cache_pending_module_exception(&resolved)?;
            }
            return Err(error);
        }
        if let Some(bound) = import_bound.as_ref()
            && self
                .module_state
                .modules
                .get(&resolved)
                .and_then(|record| record.flow_label_ceiling.as_ref())
                .is_some_and(|ceiling| !ceiling.can_flow_to(bound))
        {
            let entry_bytes = Self::estimate_string_bytes(&resolved)
                .saturating_add(Self::estimate_label_bytes(bound))
                .saturating_add(64);
            self.json_reserve_temporary(entry_bytes)?;
            *temporary_bytes = temporary_bytes.saturating_add(entry_bytes);
            deferred_flow_bounds.push((resolved.clone(), bound.clone()));
        }
        Ok(PreparedLinkDependency {
            specifier: resolved,
            source: true,
            delivered,
        })
    }

    /// In Node 24 and 26 an imported CommonJS module also has its `module.exports`
    /// under that name, whatever the file sets there itself.
    pub(super) fn whole_cjs_export_name(&self) -> Option<JsString> {
        (self.config.node_builtins.major() >= 24).then(|| JsString::from("module.exports"))
    }

    pub(super) fn declare_cjs_link_exports(
        &mut self,
        specifier: &str,
    ) -> Result<(), InterpreterError> {
        self.declare_module_export_binding(specifier, &JsString::from("default"), None)?;
        if let Some(name) = self.whole_cjs_export_name() {
            self.declare_module_export_binding(specifier, &name, None)?;
        }
        let count = self.module_state.modules[specifier].cjs_export_names.len();
        for index in 0..count {
            self.json_charge_work()?;
            let bytes = Self::estimate_js_string_bytes(
                &self.module_state.modules[specifier].cjs_export_names[index],
            );
            self.json_reserve_temporary(bytes)?;
            let name = self.module_state.modules[specifier].cjs_export_names[index].clone();
            let result = self.declare_module_export_binding(specifier, &name, None);
            drop(name);
            self.json_release_temporary(bytes);
            result?;
        }
        Ok(())
    }

    /// What the names are known by that the namespace of a loaded module shows.
    /// An import gives the namespace itself this label, because `in`, a listing
    /// of the keys and a missing export all tell the names.
    pub(super) fn module_names_label(&self, namespace: &Value) -> Label {
        match namespace {
            Value::Object(id) => self
                .object_mutation_labels
                .get(id)
                .cloned()
                .unwrap_or(Label::Public),
            _ => Label::Public,
        }
    }

    /// The names that a module exports are known by `label`. So is what its
    /// namespace shows of them, and the namespace of every module that passes
    /// all of them on. An importer that already has the namespace got it
    /// without the label, so then the run takes it.
    pub(super) fn label_module_names(
        &mut self,
        specifier: &str,
        label: &Label,
    ) -> Result<(), InterpreterError> {
        if *label == Label::Public {
            return Ok(());
        }
        if self.module_state.modules[specifier].cjs_namespace_shown_early {
            self.raise_run_label(label)?;
        }
        let mut seen = BTreeSet::from([specifier.to_string()]);
        let mut pending = vec![specifier.to_string()];
        while let Some(specifier) = pending.pop() {
            self.json_charge_work()?;
            let record = &self.module_state.modules[&specifier];
            for target in &record.star_reexporters {
                if seen.insert(target.clone()) {
                    pending.push(target.clone());
                }
            }
            let namespaces = [Some(record.namespace_object), record.require_namespace()];
            for namespace in namespaces.into_iter().flatten() {
                self.join_object_mutation_label(namespace, label)?;
            }
        }
        Ok(())
    }

    /// Source-recognized CJS names exist even when their assignment did not
    /// run. Ordinary object/primitive defaults must publish undefined for those
    /// names; callable exports keep their separate first-import getter snapshot.
    /// `exports_label` is what the exported value is known by.
    pub(super) fn publish_missing_cjs_link_exports(
        &mut self,
        specifier: &str,
        exports_label: &Label,
    ) -> Result<(), InterpreterError> {
        let count = self.module_state.modules[specifier].cjs_export_names.len();
        for index in 0..count {
            self.json_charge_work()?;
            let record = &self.module_state.modules[specifier];
            let name = &record.cjs_export_names[index];
            if record.exports.contains_key(name) {
                continue;
            }
            let bytes = Self::estimate_js_string_bytes(name).saturating_add(
                record
                    .flow_label_ceiling
                    .as_ref()
                    .map(Self::estimate_label_bytes)
                    .unwrap_or(0),
            );
            self.json_reserve_temporary(bytes)?;
            let record = &self.module_state.modules[specifier];
            let name = record.cjs_export_names[index].clone();
            // Absence can depend on branches in the wrapper. Preserve its
            // admitted conservative label instead of classifying it as public.
            let label = record
                .flow_label_ceiling
                .as_ref()
                .unwrap_or(&Label::Public)
                .join(exports_label);
            let outcome = self.publish_module_export(
                specifier,
                name,
                Value::Undefined,
                label,
                ExportPublication::Own,
            );
            self.json_release_temporary(bytes);
            outcome?;
        }
        Ok(())
    }

    fn prepare_native_module_identity(
        &mut self,
        module: &Ir3Module,
        specifier: &str,
        hash: ContentHash,
    ) -> Result<(), InterpreterError> {
        if let Some(record) = self.module_state.modules.get(specifier) {
            if record.resolved_source_hash != Some(hash) {
                return Err(Self::module_linkage_error(
                    module,
                    "native module identity changed during linking",
                ));
            }
            return Ok(());
        }
        self.ensure_module_record(module, specifier)?;
        let record = self
            .module_state
            .modules
            .get_mut(specifier)
            .expect("native record was prepared");
        record.resolved_source_hash = Some(hash);
        record.status = ModuleRuntimeStatus::LinkedNative;
        record.linkage_complete = true;
        Ok(())
    }

    fn prepare_native_module_linkage(
        &mut self,
        module: &Ir3Module,
        native: NativeBuiltinModule,
    ) -> Result<String, InterpreterError> {
        let specifier = Self::native_builtin_namespace_specifier(native);
        self.prepare_native_module_identity(
            module,
            specifier,
            native.record(specifier).canonical_hash(),
        )?;
        if let Some(record) = self.module_state.modules.get_mut(specifier) {
            record.native = Some(native);
        }
        self.declare_module_export_binding(specifier, &JsString::from("default"), None)?;
        for name in self.native_exports_for_target(native) {
            self.json_charge_work()?;
            self.declare_module_export_binding(specifier, &JsString::from(name), None)?;
        }
        Ok(specifier.to_string())
    }
}
