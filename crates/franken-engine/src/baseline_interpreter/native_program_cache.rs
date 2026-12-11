//! Bounded reuse of successfully lowered, engine-owned module factories.
//!
//! Only immutable code and static flow ceilings cross realm boundaries. Live
//! exports, closures, module records, grants and lowering receipts never do.
//! Admission, import-flow checks and the full per-realm memory charge still run
//! on every load. A miss, poisoned lock or oversized program uses normal lowering.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use super::{InterpreterCore, Ir0Module, Ir3Module, Label, LoweringContext, NativeBuiltinModule};
use crate::hash_tiers::ContentHash;

const MAX_ENTRIES: usize = 16;
const MAX_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NativeProgramKey {
    native: NativeBuiltinModule,
    syntax_hash: ContentHash,
    context_hash: ContentHash,
    bounded_imports: bool,
}

impl NativeProgramKey {
    /// The caller must have selected a fixed, authenticated native factory.
    /// Canonical AST hashes omit function-source/diagnostic metadata, so the
    /// factory identity is part of the key too. This is not a guest-code cache.
    pub(super) fn new(
        native: NativeBuiltinModule,
        ir0: &Ir0Module,
        context: &LoweringContext,
        bounded_imports: bool,
    ) -> Option<Self> {
        // These three IDs annotate the discarded lowering events/proof, not
        // executable code or flow legality. Retain every semantic option,
        // including typed-annotation None versus Some(empty). Replacing the
        // strings also prevents a tenant's trace bytes/capacity being retained.
        let semantic_context = LoweringContext {
            trace_id: String::new(),
            decision_id: String::new(),
            policy_id: String::new(),
            ..context.clone()
        };
        let context_bytes = serde_json::to_vec(&semantic_context).ok()?;
        Some(Self {
            native,
            syntax_hash: ir0.content_hash(),
            context_hash: ContentHash::compute(&context_bytes),
            bounded_imports,
        })
    }
}

#[derive(Clone)]
pub(super) struct CompiledNativeProgram {
    pub(super) module: Arc<Ir3Module>,
    pub(super) flow_ceiling: Label,
    pub(super) static_bounded_ceiling: Option<Label>,
}

struct Entry {
    key: NativeProgramKey,
    program: CompiledNativeProgram,
    bytes: u64,
}

struct NativeProgramCache {
    entries: VecDeque<Entry>,
    bytes: u64,
}

impl NativeProgramCache {
    const fn new() -> Self {
        Self {
            entries: VecDeque::new(),
            bytes: 0,
        }
    }

    fn get(&mut self, key: &NativeProgramKey) -> Option<CompiledNativeProgram> {
        let index = self.entries.iter().position(|entry| entry.key == *key)?;
        let entry = self.entries.remove(index)?;
        let program = entry.program.clone();
        self.entries.push_front(entry);
        Some(program)
    }

    fn insert(&mut self, key: NativeProgramKey, program: CompiledNativeProgram, bytes: u64) {
        if bytes > MAX_BYTES || self.entries.iter().any(|entry| entry.key == key) {
            // Concurrent misses may compile the same factory. Keep the first
            // successful immutable result; never hold the lock during lowering.
            return;
        }
        while self.entries.len() >= MAX_ENTRIES || self.bytes.saturating_add(bytes) > MAX_BYTES {
            let Some(evicted) = self.entries.pop_back() else {
                break;
            };
            self.bytes = self.bytes.saturating_sub(evicted.bytes);
        }
        self.bytes = self.bytes.saturating_add(bytes);
        self.entries.push_front(Entry {
            key,
            program,
            bytes,
        });
    }
}

static PROGRAMS: Mutex<NativeProgramCache> = Mutex::new(NativeProgramCache::new());

pub(super) fn get(key: &NativeProgramKey) -> Option<CompiledNativeProgram> {
    PROGRAMS.lock().ok()?.get(key)
}

pub(super) fn insert(key: NativeProgramKey, program: CompiledNativeProgram) {
    let module = program.module.as_ref();
    // Preserve the existing guest-visible logical charge. The host cache also
    // accounts for metadata omitted by that charge and conservative BTree node
    // overhead; both byte and entry limits apply independently.
    let map_entries = module
        .function_lengths
        .len()
        .saturating_add(module.sloppy_functions.len())
        .saturating_add(module.function_sources.len());
    let metadata_bytes = (module.instruction_locations.capacity() as u64)
        .saturating_mul(std::mem::size_of::<crate::ir_contract::Ir3InstructionLocation>() as u64)
        .saturating_add((map_entries as u64).saturating_mul(128));
    let bytes = InterpreterCore::retained_module_program_bytes(module, "")
        .saturating_add(metadata_bytes)
        .saturating_add(InterpreterCore::estimate_label_bytes(&program.flow_ceiling))
        .saturating_add(
            program
                .static_bounded_ceiling
                .as_ref()
                .map(InterpreterCore::estimate_label_bytes)
                .unwrap_or(0),
        )
        .saturating_add(std::mem::size_of::<Entry>() as u64)
        .saturating_add(std::mem::size_of::<[usize; 2]>() as u64);
    if let Ok(mut cache) = PROGRAMS.lock() {
        cache.insert(key, program, bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ast::ParseGoal;
    use crate::lowering_pipeline::{AmbientAuthorityGrant, lower_ir0_to_ir3};
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};
    use frankenengine_extension_host::host_io::HostIoExceptionProvenance;

    fn ir0(source: &str) -> Ir0Module {
        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "native-cache-test".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("fixture parses");
        Ir0Module::from_syntax_tree_with_source(tree, "native-cache-test", source)
    }

    fn context() -> LoweringContext {
        LoweringContext::new("trace-a", "decision-a", "policy-a")
    }

    fn key(source: &str) -> NativeProgramKey {
        NativeProgramKey::new(NativeBuiltinModule::Events, &ir0(source), &context(), false)
            .expect("key")
    }

    fn program() -> CompiledNativeProgram {
        CompiledNativeProgram {
            module: Arc::new(Ir3Module::new(
                ContentHash::compute(b"cache-probe"),
                "probe",
            )),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: None,
        }
    }

    #[test]
    fn key_separates_every_semantic_context_option_and_factory() {
        let syntax = ir0("let x = 1; x + 2;");
        let original = context();
        let expected =
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &original, false).unwrap();
        let mut other_ids = original.clone();
        other_ids.trace_id = "other trace".into();
        other_ids.decision_id = "other decision".into();
        other_ids.policy_id = "other policy".into();
        assert_eq!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &other_ids, false),
            Some(expected.clone()),
        );
        let variants = [
            original
                .clone()
                .with_ambient_authority_grant(AmbientAuthorityGrant::TrustedProcessShape),
            original
                .clone()
                .with_host_io_exception_provenance(HostIoExceptionProvenance::ProviderInternal),
            original
                .clone()
                .with_authenticated_commonjs_runtime_bindings(),
            original.clone().with_script_realm_lexicals(),
            original.clone().with_preserved_runtime_module_loads(),
            original.clone().with_preserved_runtime_esm_core_imports(),
            original.clone().with_forbid_dynamic_codegen(true),
            original
                .clone()
                .with_typed_hostcall_annotations(Some(Vec::new())),
        ];
        for variant in variants {
            assert_ne!(
                NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &variant, false),
                Some(expected.clone()),
            );
        }
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Fs, &syntax, &original, false),
            Some(expected.clone()),
        );
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &original, true),
            Some(expected.clone()),
        );
        let mut strict = syntax.clone();
        strict.script_strict = Some(true);
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &strict, &original, false),
            Some(expected.clone()),
        );
        let mut renamed = syntax;
        renamed.header.source_label = "other-owner".into();
        assert_ne!(
            NativeProgramKey::new(NativeBuiltinModule::Events, &renamed, &original, false),
            Some(expected),
        );
    }

    #[test]
    fn cached_code_matches_fresh_lowering_with_distinct_receipt_ids() {
        let syntax = ir0("function add(x) { return x + 2; } add(40);");
        let first = lower_ir0_to_ir3(&syntax, &context()).expect("first compile");
        let other = LoweringContext::new("trace-b", "decision-b", "policy-b");
        let fresh = lower_ir0_to_ir3(&syntax, &other).expect("fresh compile");
        assert_eq!(first.ir3, fresh.ir3);
        assert_eq!(first.ir3.content_hash(), fresh.ir3.content_hash());
        assert_eq!(
            first.ir3.instruction_locations,
            fresh.ir3.instruction_locations
        );
        assert_ne!(
            first.ir2_flow_proof_artifact.trace_id,
            fresh.ir2_flow_proof_artifact.trace_id
        );
        let compiled = CompiledNativeProgram {
            module: Arc::new(first.ir3),
            flow_ceiling: Label::Internal,
            static_bounded_ceiling: None,
        };
        let mut cache = NativeProgramCache::new();
        let key =
            NativeProgramKey::new(NativeBuiltinModule::Events, &syntax, &context(), false).unwrap();
        cache.insert(key.clone(), compiled.clone(), 1024);
        let hit = cache.get(&key).expect("cached program");
        assert!(Arc::ptr_eq(&hit.module, &compiled.module));
        assert_eq!(hit.module.as_ref(), &fresh.ir3);
        assert_eq!(hit.flow_ceiling, Label::Internal);
    }

    #[test]
    fn cache_enforces_lru_entry_and_byte_limits_without_mutating_live_code() {
        let mut cache = NativeProgramCache::new();
        let keys: Vec<_> = (0..=MAX_ENTRIES).map(|n| key(&format!("{n};"))).collect();
        let live = program();
        for entry in &keys[..MAX_ENTRIES] {
            cache.insert(entry.clone(), live.clone(), 100);
        }
        assert!(cache.get(&keys[0]).is_some());
        cache.insert(keys[MAX_ENTRIES].clone(), program(), 100);
        assert!(cache.get(&keys[0]).is_some());
        assert!(cache.get(&keys[1]).is_none());
        assert_eq!(cache.entries.len(), MAX_ENTRIES);
        assert_eq!(cache.bytes, 100 * MAX_ENTRIES as u64);
        assert_eq!(live.module.header.source_label, "probe");

        let mut cache = NativeProgramCache::new();
        cache.insert(keys[0].clone(), live.clone(), MAX_BYTES / 2 + 1);
        cache.insert(keys[1].clone(), program(), MAX_BYTES / 2 + 1);
        assert!(cache.get(&keys[0]).is_none());
        assert!(cache.get(&keys[1]).is_some());
        cache.insert(keys[2].clone(), program(), MAX_BYTES + 1);
        assert!(cache.get(&keys[2]).is_none());
        assert!(cache.get(&keys[1]).is_some());
        assert!(cache.bytes <= MAX_BYTES);
        assert_eq!(live.module.header.source_label, "probe");
    }
}
