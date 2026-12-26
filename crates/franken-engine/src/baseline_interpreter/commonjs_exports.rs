//! CommonJS callable values retain their identity as the default export while
//! source-recognized own properties form the first ESM import's snapshot.

use super::*;
use crate::ast::{Expression, Statement};
use crate::lowering_pipeline::{CommonJsExportScan, visit_commonjs_export_names};

impl InterpreterCore {
    /// Retain candidates in source discovery order. Namespace keys are sorted
    /// after values are captured, because an earlier getter may mutate a later
    /// candidate. The temporary deduplication index is released after scanning.
    pub(super) fn collect_cjs_export_names_with_summary(
        &mut self,
        specifier: &str,
        statements: &mut [Statement],
    ) -> Result<super::native_program_cache::CjsExportScanSummary, InterpreterError> {
        const CJS_SCAN_NODES_PER_WORK_UNIT: u64 = 64;
        let mut seen = BTreeSet::new();
        let mut temporary_bytes = 0u64;
        let mut scratch_temp_bytes = 0u64;
        let mut peak_temp_bytes = 0u64;
        let mut scan_steps = 0u64;
        let mut work_charges = 0u64;
        let mut export_names = Vec::new();
        let mut reexport_requests = Vec::new();
        let mut refusal = None;
        let scan = visit_commonjs_export_names(statements, |event| {
            let outcome = (|| {
                let (expression, reexported) = match event {
                    CommonJsExportScan::Step => {
                        let charge = scan_steps.is_multiple_of(CJS_SCAN_NODES_PER_WORK_UNIT);
                        scan_steps = scan_steps.saturating_add(1);
                        return if charge {
                            work_charges = work_charges.saturating_add(1);
                            self.json_charge_work()
                        } else {
                            Ok(())
                        };
                    }
                    CommonJsExportScan::ReserveScratch(bytes) => {
                        scratch_temp_bytes = scratch_temp_bytes.saturating_add(bytes);
                        peak_temp_bytes =
                            peak_temp_bytes.max(temporary_bytes.saturating_add(scratch_temp_bytes));
                        return self.json_reserve_temporary(bytes);
                    }
                    CommonJsExportScan::ReleaseScratch(bytes) => {
                        scratch_temp_bytes = scratch_temp_bytes.saturating_sub(bytes);
                        self.json_release_temporary(bytes);
                        return Ok(());
                    }
                    CommonJsExportScan::AllocationFailure => {
                        return Err(
                            self.memory_budget_error(u64::MAX, self.heap_object_count_u32())
                        );
                    }
                    CommonJsExportScan::Name(expression) => (expression, false),
                    CommonJsExportScan::Reexport(expression) => (expression, true),
                };
                let payload_bytes = match expression {
                    Expression::Identifier(name) => Self::estimate_string_bytes(name),
                    Expression::StringLiteral(name) => Self::estimate_js_string_bytes(name),
                    _ => unreachable!("collector emits only static string names"),
                };
                let entry_bytes =
                    (std::mem::size_of::<JsString>() as u64).saturating_add(payload_bytes);
                peak_temp_bytes = peak_temp_bytes.max(
                    temporary_bytes
                        .saturating_add(scratch_temp_bytes)
                        .saturating_add(entry_bytes),
                );
                // Admission precedes identifier conversion or an exact UTF-16
                // string clone, including names that turn out to be duplicates.
                self.check_temporary_memory_budget(entry_bytes)?;
                let name = match expression {
                    Expression::Identifier(name) => JsString::from(name.as_str()),
                    Expression::StringLiteral(name) => name.clone(),
                    _ => unreachable!("collector emits only static string names"),
                };
                if reexported {
                    if self.retain_cjs_reexport_request(specifier, &name)? {
                        reexport_requests.push(name);
                    }
                    return Ok(());
                }
                if matches!(name.as_str(), Some("default" | "module.exports"))
                    || seen.contains(&name)
                {
                    return Ok(());
                }
                let retained_bytes = Self::module_local_binding_export_bytes(&name);
                let index_bytes = MEMORY_ESTIMATE_MAP_ENTRY_BYTES.saturating_add(retained_bytes);
                self.json_reserve_temporary(index_bytes)?;
                if let Err(error) = self.apply_memory_component_delta(0, retained_bytes) {
                    self.json_release_temporary(index_bytes);
                    return Err(error);
                }
                temporary_bytes = temporary_bytes.saturating_add(index_bytes);
                peak_temp_bytes =
                    peak_temp_bytes.max(temporary_bytes.saturating_add(scratch_temp_bytes));
                seen.insert(name.clone());
                export_names.push(name.clone());
                self.module_state
                    .modules
                    .get_mut(specifier)
                    .expect("CommonJS module record exists before scanning")
                    .cjs_export_names
                    .push(name);
                Ok(())
            })();
            match outcome {
                Ok(()) => true,
                Err(error) => {
                    refusal = Some(error);
                    false
                }
            }
        });
        drop(seen);
        self.json_release_temporary(temporary_bytes);
        if let Some(error) = refusal {
            return Err(error);
        }
        scan.map_err(|error| InterpreterError::ModuleLoweringFailed {
            specifier: specifier.to_string(),
            error: error.to_string(),
        })?;
        Ok(super::native_program_cache::CjsExportScanSummary {
            work_charges,
            peak_temp_bytes,
            export_names,
            reexport_requests,
        })
    }

    /// Whether the request is new to this module, whose record keeps it.
    fn retain_cjs_reexport_request(
        &mut self,
        specifier: &str,
        request: &JsString,
    ) -> Result<bool, InterpreterError> {
        let known = |record: &ModuleRuntimeRecord| record.cjs_reexports.requests.contains(request);
        if self.module_state.modules.get(specifier).is_some_and(known) {
            return Ok(false);
        }
        self.apply_memory_component_delta(0, Self::module_local_binding_export_bytes(request))?;
        self.module_state
            .modules
            .get_mut(specifier)
            .expect("CommonJS module record exists before scanning")
            .cjs_reexports
            .requests
            .insert(request.clone());
        Ok(true)
    }

    /// `require` has loaded a file for the current module. Remember which, if
    /// the module's source hands the result on as its own `module.exports`.
    pub(super) fn note_cjs_reexport(
        &mut self,
        request: &JsString,
        resolved: &str,
    ) -> Result<(), InterpreterError> {
        let Some(owner) = self.current_module_specifier.as_deref() else {
            return Ok(());
        };
        let Some(record) = self.module_state.modules.get(owner) else {
            return Ok(());
        };
        let loaded = record.cjs_reexports.loaded.as_deref();
        if loaded == Some(resolved) || !record.cjs_reexports.requests.contains(request) {
            return Ok(());
        }
        let old_bytes = loaded.map_or(0, Self::module_star_source_bytes);
        self.apply_memory_component_delta(old_bytes, Self::module_star_source_bytes(resolved))?;
        if let Some(owner) = self.current_module_specifier.as_deref()
            && let Some(record) = self.module_state.modules.get_mut(owner)
        {
            record.cjs_reexports.loaded = Some(resolved.to_string());
        }
        Ok(())
    }

    /// The module and, while a file hands on what it required, the file that
    /// came from: a callable has the names recognized in any of them.
    fn cjs_callable_sources(&self, specifier: &str) -> Vec<&ModuleRuntimeRecord> {
        let mut visited = BTreeSet::new();
        let mut sources = Vec::new();
        let mut next = Some(specifier);
        while let Some(source) = next
            && visited.insert(source)
            && let Some(record) = self.module_state.modules.get(source)
        {
            sources.push(record);
            next = record.cjs_reexports.loaded.as_deref();
        }
        sources
    }

    /// A summary cannot express the exact point where a tight budget fails
    /// between two names. Prove the whole scan fits even if all retained
    /// names and peak scratch coexist. Otherwise run the original visitor
    /// so the error, partial work and retained prefix remain identical.
    pub(super) fn cjs_export_scan_fits(
        &self,
        summary: &super::native_program_cache::CjsExportScanSummary,
    ) -> bool {
        let Some(end) = self.instructions_executed.checked_add(summary.work_charges) else {
            return false;
        };
        let bytes = summary
            .export_names
            .iter()
            .chain(&summary.reexport_requests)
            .fold(summary.peak_temp_bytes, |total, name| {
                total.saturating_add(Self::module_local_binding_export_bytes(name))
            });
        end <= self.config.instruction_budget && self.check_temporary_memory_budget(bytes).is_ok()
    }

    /// Replay the exact work charges, peak temporary memory admission, and
    /// retained CommonJS export list captured during initial native factory
    /// lowering (`RC-1210-5B`).
    pub(super) fn replay_cjs_export_scan_summary(
        &mut self,
        specifier: &str,
        summary: &super::native_program_cache::CjsExportScanSummary,
    ) -> Result<(), InterpreterError> {
        for _ in 0..summary.work_charges {
            self.json_charge_work()?;
        }
        if summary.peak_temp_bytes > 0 {
            self.check_temporary_memory_budget(summary.peak_temp_bytes)?;
        }
        for name in &summary.export_names {
            let retained_bytes = Self::module_local_binding_export_bytes(name);
            self.apply_memory_component_delta(0, retained_bytes)?;
            self.module_state
                .modules
                .get_mut(specifier)
                .expect("CommonJS module record exists before replaying exports")
                .cjs_export_names
                .push(name.clone());
        }
        for request in &summary.reexport_requests {
            self.retain_cjs_reexport_request(specifier, request)?;
        }
        Ok(())
    }

    /// Getter failures are consumed locally. Park a caller-owned completion
    /// in the existing rooted/accounted abrupt stack so an isolated accessor
    /// throw cannot overwrite it; preserve the exact pending finally edge too.
    fn cjs_callable_export_value(
        &mut self,
        program: &Ir3Module,
        holder: ObjectId,
        key: &RuntimePropertyKey,
        receiver: &Value,
    ) -> Result<Value, InterpreterError> {
        let saved_abrupt = self.pending_exception.is_some() || self.pending_return.is_some();
        self.suspend_current_abrupt_completion()?;
        let saved_finally_entry = self.pending_finally_entry.take();
        let read = self.iterator_protocol_property(Some(program), holder, key, receiver.clone());
        self.pending_finally_entry = saved_finally_entry;
        let outcome = match read {
            Ok(value) => Ok(value),
            Err(error)
                if matches!(error, InterpreterError::UncaughtException { .. })
                    || Self::js_catchable_error_name(&error).is_some() =>
            {
                // A getter throw becomes undefined, but the exact thrown
                // value's label still influences that exported undefined.
                (|| {
                    if let Some((thrown, label)) = self.take_pending_exception_slot() {
                        self.json_observe_label(label)?;
                        drop(thrown);
                    }
                    self.observe_scoped_callback_result()?;
                    Ok(Value::Undefined)
                })()
            }
            Err(error) => Err(error),
        };
        if saved_abrupt {
            self.restore_suspended_abrupt_completion();
        }
        outcome
    }

    /// Called only after a successful wrapper, on an actual ESM request.
    /// require() keeps returning the original callable without evaluating its
    /// exported getters. The selected default is already rooted in the module
    /// record; do not re-read a potentially stateful module.exports getter.
    pub(super) fn materialize_cjs_callable_exports(
        &mut self,
        specifier: &str,
    ) -> Result<(), InterpreterError> {
        let record = self.module_state.modules.get(specifier).ok_or_else(|| {
            InterpreterError::ModuleEvaluationFailed {
                specifier: specifier.to_string(),
                reason: "CommonJS export snapshot has no module record".to_string(),
            }
        })?;
        match record.cjs_callable_exports {
            CjsCallableExportState::Complete => return Ok(()),
            CjsCallableExportState::Failed => {
                if record.evaluation_exception.is_some() {
                    return self.rethrow_cached_module_exception(specifier);
                }
                // Never make a terminal resource/policy refusal catchable on
                // a subsequent import, or expose a partially built namespace.
                return Err(InterpreterError::InternalError {
                    details: "CommonJS export snapshot was refused".to_string(),
                });
            }
            CjsCallableExportState::Evaluating => {
                let promise = self.ensure_module_evaluation_promise(specifier)?;
                self.pending_async_module_import = Some((specifier.to_string(), promise));
                return Ok(());
            }
            CjsCallableExportState::Pending => {}
        }
        let Some(export_value) = record
            .exports
            .get(&JsString::from("default"))
            .filter(|value| value.is_callable())
        else {
            return Ok(());
        };
        let sources = self.cjs_callable_sources(specifier);
        let mut source_names = sources
            .iter()
            .flat_map(|source| &source.cjs_export_names)
            .peekable();
        if source_names.peek().is_none() {
            self.module_state
                .modules
                .get_mut(specifier)
                .expect("snapshot module remains present")
                .cjs_callable_exports = CjsCallableExportState::Complete;
            return Ok(());
        }
        let namespace = record.namespace_object;
        let snapshot_bytes = Self::estimate_value_bytes(export_value).saturating_add(
            Self::saturating_sum(source_names.map(Self::module_local_binding_export_bytes)),
        );
        let program = record.compiled_module.clone().ok_or_else(|| {
            InterpreterError::ModuleEvaluationFailed {
                specifier: specifier.to_string(),
                reason: "CommonJS export snapshot has no retained program".to_string(),
            }
        })?;
        self.json_reserve_temporary(snapshot_bytes)?;
        let record = self
            .module_state
            .modules
            .get(specifier)
            .expect("snapshot module remains present");
        let export_value = record
            .exports
            .get(&JsString::from("default"))
            .expect("selected callable default remains rooted")
            .clone();
        let mut seen = BTreeSet::new();
        let names = self
            .cjs_callable_sources(specifier)
            .into_iter()
            .flat_map(|source| &source.cjs_export_names)
            .filter(|name| seen.insert(*name))
            .cloned()
            .collect::<Vec<_>>();
        self.module_state
            .modules
            .get_mut(specifier)
            .expect("snapshot module remains present")
            .cjs_callable_exports = CjsCallableExportState::Evaluating;

        let initialized = (|| {
            let observation = self.begin_property_observation([])?;
            let outcome = (|| {
                let default_key = RuntimePropertyKey::String(JsString::from("default"));
                let selected_label =
                    self.own_stored_runtime_property_label(namespace, &default_key);
                self.json_observe_label(selected_label)?;
                // This canonical holder covers ordinary/async/generator,
                // bound and native functions as well as callable Proxies.
                // Create storage so a source-recognized intrinsic name can
                // be observed even if no assignment executed at runtime.
                let holder = self
                    .own_property_holder(Some(&program), &export_value, true)?
                    .ok_or_else(|| InterpreterError::InternalError {
                        details: "CommonJS callable has no property storage".to_string(),
                    })?;
                if let Some(contents) = self.object_mutation_labels.get(&holder).cloned() {
                    self.json_observe_label(contents)?;
                }
                for name in &names {
                    self.json_charge_work()?;
                    let key = RuntimePropertyKey::String(name.clone());
                    // HasOwnProperty precedes Get. Descriptor trap failures
                    // reject the import and must not enter the getter catch.
                    let own = self
                        .proxy_target_descriptor_fields(Some(&program), holder, &key, 0)?
                        .is_some();
                    let value = if own {
                        self.cjs_callable_export_value(&program, holder, &key, &export_value)?
                    } else {
                        Value::Undefined
                    };
                    let label = self.json_parse_context_label()?;
                    self.publish_module_export(
                        specifier,
                        name.clone(),
                        value,
                        label,
                        ExportPublication::Own,
                    )?;
                }
                self.sort_module_namespace_keys(specifier)
            })();
            self.finish_property_write_observation(observation, outcome)
        })();
        drop(names);
        drop(export_value);
        self.json_release_temporary(snapshot_bytes);
        let initialized = self.materialize_module_guest_exception(initialized);
        match initialized {
            Ok(()) => {
                if let Some(promise) = self
                    .module_state
                    .modules
                    .get(specifier)
                    .and_then(|record| record.evaluation_promise)
                    && let Err(error) = self.fulfill_promise(
                        promise,
                        Self::value_to_js_value(&Value::Object(namespace)),
                        Label::Public,
                    )
                {
                    self.module_state
                        .modules
                        .get_mut(specifier)
                        .expect("snapshot module remains present")
                        .cjs_callable_exports = CjsCallableExportState::Failed;
                    return Err(error);
                }
                self.module_state
                    .modules
                    .get_mut(specifier)
                    .expect("snapshot module remains present")
                    .cjs_callable_exports = CjsCallableExportState::Complete;
                Ok(())
            }
            Err(error) => {
                self.module_state
                    .modules
                    .get_mut(specifier)
                    .expect("snapshot module remains present")
                    .cjs_callable_exports = CjsCallableExportState::Failed;
                if matches!(error, InterpreterError::UncaughtException { .. }) {
                    self.cache_pending_module_exception(specifier)?;
                    if let Some(promise) = self
                        .module_state
                        .modules
                        .get(specifier)
                        .and_then(|record| record.evaluation_promise)
                    {
                        // This internal dependency is always observed by the
                        // guest-facing reentrant import Promises.
                        self.promise_store
                            .mark_rejection_handled(promise)
                            .map_err(|failure| InterpreterError::InternalError {
                                details: failure.to_string(),
                            })?;
                        let exception_bytes = self
                            .module_state
                            .modules
                            .get(specifier)
                            .and_then(|record| record.evaluation_exception.as_ref())
                            .map(Self::module_evaluation_exception_bytes)
                            .expect("guest snapshot failure was retained");
                        self.json_reserve_temporary(exception_bytes)?;
                        let (thrown, label) = self
                            .module_state
                            .modules
                            .get(specifier)
                            .and_then(|record| record.evaluation_exception.as_ref())
                            .expect("guest snapshot failure was retained")
                            .clone();
                        let rejected = self
                            .promise_value(&thrown)
                            .and_then(|reason| self.reject_promise(promise, reason, label));
                        drop(thrown);
                        self.json_release_temporary(exception_bytes);
                        rejected?;
                    }
                }
                Err(error)
            }
        }
    }
}
