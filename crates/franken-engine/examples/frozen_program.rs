#![forbid(unsafe_code)]
//! Run a flat, in-memory graph. Pass an entry and all of its dependencies,
//! for example `frozen_program main.cjs math.cjs data.json`. Add
//! `--public-code` first only if the supplied sources are public program code.
//! The interpreter gets no filesystem access and JSON always stays host data.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::capability::RuntimeCapability;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_engine::module_resolver::{
    CapabilityPolicyHook, DeterministicModuleResolver, ExecutionModuleResolver, ImportStyle,
    ModuleDefinition, ModuleRequest, ModuleResolver, ModuleSyntax, ResolutionContext,
};
use frankenengine_engine::runtime_config::RuntimeConfig;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut files = std::env::args().skip(1).peekable();
    let public = files.next_if(|arg| arg == "--public-code").is_some();
    let mut registry = DeterministicModuleResolver::new("/app");
    let mut ids = BTreeSet::new();
    let mut code = BTreeSet::new();
    let mut entry = None;
    for file in files {
        let path = Path::new(&file);
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("missing filename")?;
        let id = format!("/app/{name}");
        if !ids.insert(id.clone()) {
            return Err(format!("duplicate module name {name}").into());
        }
        let syntax = match path.extension().and_then(|s| s.to_str()) {
            Some("cjs") => ModuleSyntax::CommonJs,
            Some("mjs") => ModuleSyntax::EsModule,
            Some("json") if entry.is_some() => ModuleSyntax::Json,
            _ => return Err(format!("unsupported module {name}").into()),
        };
        if public && syntax != ModuleSyntax::Json {
            code.insert(id.clone());
        }
        entry.get_or_insert((id.clone(), syntax));
        registry.register_workspace_module(
            id,
            ModuleDefinition::new(syntax, std::fs::read_to_string(path)?)
                .require_capability(RuntimeCapability::ModuleLoad),
        )?;
    }
    let (id, syntax) = entry.ok_or("expected an entry.cjs or entry.mjs and its dependencies")?;
    let commonjs = syntax == ModuleSyntax::CommonJs;
    let style = if commonjs {
        ImportStyle::Require
    } else {
        ImportStyle::Import
    };
    let policy = CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad]));
    let source = registry.resolve(
        &ModuleRequest::new(&id, style),
        &ResolutionContext::new("example", "admission", "frozen"),
        &policy,
    )?;
    let mut resolver = ExecutionModuleResolver::new(id, Arc::new(registry), Arc::new(policy));
    if public {
        resolver = resolver.with_frozen_program_code(code);
    }
    let config = OrchestratorConfig {
        commonjs_entry: commonjs,
        parse_goal: if commonjs {
            ParseGoal::Script
        } else {
            ParseGoal::Module
        },
        ..OrchestratorConfig::default()
    };
    let mut runtime = RuntimeConfig::default();
    runtime.execution.deterministic_budget = 50_000_000;
    runtime.execution.throughput_budget = 50_000_000;
    let mut engine = ExecutionOrchestrator::try_new_lab_with_runtime_config(config, runtime)?;
    let package = ExtensionPackage {
        extension_id: "frozen-program".into(),
        source: source.module.record.source.clone(),
        source_file: None,
        module_root: None,
        capabilities: vec!["module_load".into(), "builtin".into()],
        version: "1.0.0".into(),
        metadata: Default::default(),
    };
    let result = engine.execute_resolved_entry_with_resolver(&package, &source, resolver)?;
    for line in result.console_output {
        println!("{}", line.message);
    }
    eprintln!(
        "instructions={} tier_i={} specialized={} completion={:?}",
        result.instructions_executed,
        result.tier_i_instructions_executed,
        result.tier_i_specialized_instructions_executed,
        result.completion_label
    );
    Ok(())
}
