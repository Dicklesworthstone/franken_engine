//! Closed-world ESM client builds using the native React compiler.
//!
//! Source capture is bounded by an explicit project root and resource limits.
//! Modules remain ESM, so the browser owns live bindings, cycles, top-level
//! await, and evaluation order. No guest code or external provider is executed
//! while building. Literal dynamic imports retain lazy ESM execution and share
//! the bounded graph with static imports. Local JSON dependencies with the
//! explicit `type: "json"` attribute become default-only ESM assets. Computed
//! imports, CommonJS, other attributes, and other non-code assets are refused.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ast::{ExportKind, Expression, ImportClause, ParseGoal, Statement};
use crate::capability::RuntimeCapability;
use crate::evidence_ledger::RuntimeEvidenceAuthority;
use crate::execution_orchestrator::{ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig};
use crate::hash_tiers::ContentHash;
use crate::import_attributes::ImportAttributes;
use crate::jsx_tsx_parser::import_call_candidates;
use crate::lowering_pipeline::AmbientAuthorityGrant;
use crate::module_resolver::{
    CapabilityPolicyHook, DeterministicModuleResolver, ExecutionModuleResolver, ImportStyle,
    ModuleDefinition, ModuleDependency, ModuleRequest, ModuleResolver, ModuleSyntax,
    ResolutionContext, validate_import_attributes,
};
use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
use crate::react_compilation_pipeline::{
    ReactCompileConfig, ReactInputLanguage, compile_react_module,
};
use crate::runtime_config::RuntimeConfig;

pub const REACT_CLIENT_BUILD_SCHEMA_VERSION: &str = "franken-engine.react-client-build.v1";
pub const REACT_SSR_BUILD_SCHEMA_VERSION: &str = "franken-engine.react-ssr-build.v1";
pub const REACT_HYDRATION_BUILD_SCHEMA_VERSION: &str = "franken-engine.react-hydration-build.v1";
const EXTENSIONS: &[&str] = &["js", "mjs", "jsx", "ts", "mts", "tsx"];
const SSR_BUILTIN_REACT_SPECIFIERS: &[&str] =
    &["react", "react/jsx-dev-runtime", "react/jsx-runtime"];
const SSR_RUNNER_MODULE_PATH: &str = "/__franken_ssr_runner__.mjs";
const SSR_PRELUDE_SPECIFIER: &str = "react/__franken_ssr_prelude__";
const HYDRATION_CONTAINER_ID: &str = "root";
const HYDRATION_BOOTSTRAP_ASSET: &str = "hydration-bootstrap.mjs";

/// Explicit inputs to an offline client build. `entry` is relative to the
/// caller's working directory; `project_root` bounds every captured source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactClientBuildConfig {
    pub project_root: PathBuf,
    pub entry: PathBuf,
    pub externals: BTreeMap<String, String>,
    pub compile: ReactCompileConfig,
    pub max_modules: usize,
    pub max_source_bytes: usize,
    pub max_output_bytes: usize,
}

impl Default for ReactClientBuildConfig {
    fn default() -> Self {
        Self {
            project_root: PathBuf::from("."),
            entry: PathBuf::from("index.jsx"),
            externals: BTreeMap::new(),
            compile: ReactCompileConfig::default(),
            max_modules: 1_024,
            max_source_bytes: 32 * 1_024 * 1_024,
            max_output_bytes: 64 * 1_024 * 1_024,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactClientDependency {
    pub specifier: String,
    /// An emitted asset path for a local module, or an explicitly selected URL.
    pub target: String,
    pub external: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactClientModuleAsset {
    pub source_path: String,
    pub asset_path: String,
    pub code: String,
    pub source_map: Option<String>,
    pub source_hash: ContentHash,
    pub output_hash: ContentHash,
    pub dependencies: Vec<ReactClientDependency>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactClientBuild {
    pub schema_version: String,
    pub entry_asset: String,
    /// Commits compiler options and resource limits without retaining host paths.
    pub config_hash: ContentHash,
    pub graph_hash: ContentHash,
    pub modules: Vec<ReactClientModuleAsset>,
    /// The complete explicit provider configuration; no default CDN is chosen.
    pub import_map: BTreeMap<String, String>,
}

impl ReactClientBuild {
    /// Verify the complete content identity before consuming or publishing a
    /// serialized build. This checks integrity, not producer authenticity.
    pub fn verify_integrity(&self) -> BuildResult<()> {
        let malformed = || {
            ReactClientBuildError::new(
                "FE-REACT-BUILD-INTEGRITY",
                "client graph identity or module linkage is invalid",
            )
        };
        if self.schema_version != REACT_CLIENT_BUILD_SCHEMA_VERSION
            || self.modules.is_empty()
            || self
                .modules
                .windows(2)
                .any(|pair| pair[0].source_path >= pair[1].source_path)
        {
            return Err(malformed());
        }
        validate_externals(&self.import_map)?;
        let mut paths = BTreeSet::new();
        for module in &self.modules {
            if module.asset_path != asset_path(&module.source_path)
                || !paths.insert(module.asset_path.as_str())
                || module.output_hash != ContentHash::compute(module.code.as_bytes())
            {
                return Err(malformed());
            }
        }
        if !paths.contains(self.entry_asset.as_str()) {
            return Err(malformed());
        }
        for module in &self.modules {
            for dependency in &module.dependencies {
                let linked = if dependency.external {
                    self.import_map.get(&dependency.specifier) == Some(&dependency.target)
                } else {
                    paths.contains(dependency.target.as_str())
                };
                if !linked {
                    return Err(malformed());
                }
            }
        }
        if self.graph_hash
            != graph_identity_hash(
                &self.entry_asset,
                self.config_hash,
                &self.import_map,
                &self.modules,
            )?
        {
            return Err(malformed());
        }
        Ok(())
    }
}

/// Content-addressed native server-side rendering (SSR) build over a bounded
/// closed-world multi-file ES-module graph (`bd-9vouw.509`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactSsrBuild {
    pub schema_version: String,
    pub entry_asset: String,
    /// Commits compiler options and resource limits without retaining host paths.
    pub config_hash: ContentHash,
    pub graph_hash: ContentHash,
    pub html_hash: ContentHash,
    pub rendered_html: String,
    pub rendered_root_kind: String,
    pub rendered_element_count: u64,
    pub modules: Vec<ReactClientModuleAsset>,
    /// Offline built-in server React runtime specifiers resolved during SSR.
    pub runtime_builtins: Vec<String>,
}

impl ReactSsrBuild {
    /// Verify complete content identity before consuming or publishing a
    /// serialized SSR build.
    pub fn verify_integrity(&self) -> BuildResult<()> {
        let malformed = || {
            ReactClientBuildError::new(
                "FE-REACT-SSR-INTEGRITY",
                "SSR graph identity, module linkage, or rendered HTML hash is invalid",
            )
        };
        if self.schema_version != REACT_SSR_BUILD_SCHEMA_VERSION
            || self.modules.is_empty()
            || self
                .modules
                .windows(2)
                .any(|pair| pair[0].source_path >= pair[1].source_path)
        {
            return Err(malformed());
        }
        if self
            .runtime_builtins
            .windows(2)
            .any(|pair| pair[0] >= pair[1])
            || self
                .runtime_builtins
                .iter()
                .any(|spec| !SSR_BUILTIN_REACT_SPECIFIERS.contains(&spec.as_str()))
        {
            return Err(malformed());
        }
        if !matches!(
            self.rendered_root_kind.as_str(),
            "element" | "function_component" | "named_render" | "named_app" | "primitive"
        ) {
            return Err(malformed());
        }
        if self.html_hash != ContentHash::compute(self.rendered_html.as_bytes()) {
            return Err(malformed());
        }
        let builtins: BTreeSet<&str> = self.runtime_builtins.iter().map(String::as_str).collect();
        let mut paths = BTreeSet::new();
        for module in &self.modules {
            if module.asset_path != asset_path(&module.source_path)
                || !paths.insert(module.asset_path.as_str())
                || module.output_hash != ContentHash::compute(module.code.as_bytes())
            {
                return Err(malformed());
            }
        }
        if !paths.contains(self.entry_asset.as_str()) {
            return Err(malformed());
        }
        for module in &self.modules {
            for dependency in &module.dependencies {
                let linked = if dependency.external {
                    builtins.contains(dependency.specifier.as_str())
                        && dependency.target == format!("builtin:ssr:{}", dependency.specifier)
                } else {
                    paths.contains(dependency.target.as_str())
                };
                if !linked {
                    return Err(malformed());
                }
            }
        }
        if self.graph_hash
            != ssr_graph_identity_hash(
                &self.entry_asset,
                self.config_hash,
                self.html_hash,
                &self.rendered_root_kind,
                self.rendered_element_count,
                &self.runtime_builtins,
                &self.modules,
            )?
        {
            return Err(malformed());
        }
        Ok(())
    }
}

/// Content-addressed hydration handoff build coupling an identical closed-world
/// source graph across both client ESM compilation and native SSR rendering
/// (`bd-9vouw.509`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactHydrationBuild {
    pub schema_version: String,
    pub container_id: String,
    pub entry_asset: String,
    pub bootstrap_asset: String,
    pub client_graph_hash: ContentHash,
    pub ssr_graph_hash: ContentHash,
    pub html_hash: ContentHash,
    pub bootstrap_hash: ContentHash,
    pub index_html_hash: ContentHash,
    pub hydration_hash: ContentHash,
    pub bootstrap_code: String,
    pub index_html: String,
    pub client: ReactClientBuild,
    pub ssr: ReactSsrBuild,
}

impl ReactHydrationBuild {
    /// Verify complete client, SSR, graph-parity, bootstrap, and HTML identity.
    pub fn verify_integrity(&self) -> BuildResult<()> {
        let malformed = || {
            ReactClientBuildError::new(
                "FE-REACT-HYDRATION-INTEGRITY",
                "hydration handoff identity, graph parity, or HTML/bootstrap linkage is invalid",
            )
        };
        if self.schema_version != REACT_HYDRATION_BUILD_SCHEMA_VERSION
            || self.container_id != HYDRATION_CONTAINER_ID
            || self.bootstrap_asset != HYDRATION_BOOTSTRAP_ASSET
        {
            return Err(malformed());
        }
        self.client.verify_integrity()?;
        self.ssr.verify_integrity()?;
        if self.client_graph_hash != self.client.graph_hash
            || self.ssr_graph_hash != self.ssr.graph_hash
            || self.html_hash != self.ssr.html_hash
            || self.entry_asset != self.client.entry_asset
            || self.entry_asset != self.ssr.entry_asset
        {
            return Err(malformed());
        }
        if self.client.modules.len() != self.ssr.modules.len()
            || self
                .client
                .modules
                .iter()
                .zip(&self.ssr.modules)
                .any(|(c, s)| c.source_path != s.source_path || c.source_hash != s.source_hash)
        {
            return Err(malformed());
        }
        if self.bootstrap_hash != ContentHash::compute(self.bootstrap_code.as_bytes())
            || self.index_html_hash != ContentHash::compute(self.index_html.as_bytes())
        {
            return Err(malformed());
        }
        CanonicalEs2020Parser
            .parse(self.bootstrap_code.as_str(), ParseGoal::Module)
            .map_err(|_| malformed())?;
        let expected_hash = hydration_identity_hash(
            &self.container_id,
            &self.entry_asset,
            &self.bootstrap_asset,
            self.client_graph_hash,
            self.ssr_graph_hash,
            self.html_hash,
            self.bootstrap_hash,
        )?;
        if self.hydration_hash != expected_hash {
            return Err(malformed());
        }
        let expected_div = format!(
            "<div id=\"{}\" data-franken-hydration-hash=\"{}\">{}</div>",
            self.container_id,
            self.hydration_hash.to_hex(),
            self.ssr.rendered_html
        );
        if !self.index_html.contains(&expected_div) {
            return Err(malformed());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReactClientBuildError {
    pub code: &'static str,
    pub message: String,
}

impl ReactClientBuildError {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl fmt::Display for ReactClientBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for ReactClientBuildError {}

type BuildResult<T> = Result<T, ReactClientBuildError>;

#[derive(Debug)]
struct SourceImport {
    specifier: String,
    span: std::ops::Range<usize>,
    /// A declaration prefix for static imports; None edits only the literal
    /// argument of import(), retaining comments and lazy execution.
    declaration: Option<String>,
    attributes: ImportAttributes,
    /// JSON module namespaces expose only `default`. Namespace and star edges
    /// are valid; named imports and reexports must name that one export.
    json_exports_valid: bool,
}

#[derive(Debug)]
struct SourceEdit {
    start: usize,
    end: usize,
    replacement: String,
}

struct CapturedReactGraph {
    entry_asset: String,
    config_hash: ContentHash,
    modules: Vec<ReactClientModuleAsset>,
    runtime_builtins: Vec<String>,
}

/// Compile the complete reachable local module graph before returning assets.
/// No output paths are written, including on a missing dependency or refusal.
pub fn build_react_client(config: &ReactClientBuildConfig) -> BuildResult<ReactClientBuild> {
    let captured = capture_react_module_graph(config, false)?;
    let build = ReactClientBuild {
        schema_version: REACT_CLIENT_BUILD_SCHEMA_VERSION.to_string(),
        graph_hash: graph_identity_hash(
            &captured.entry_asset,
            captured.config_hash,
            &config.externals,
            &captured.modules,
        )?,
        entry_asset: captured.entry_asset,
        config_hash: captured.config_hash,
        modules: captured.modules,
        import_map: config.externals.clone(),
    };
    build.verify_integrity()?;
    Ok(build)
}

/// Compile a bounded closed-world multi-file React module graph and execute
/// deterministic synchronous SSR natively inside FrankenEngine (`bd-9vouw.509`).
///
/// Built-in offline React JSX runtime modules (`react`, `react/jsx-runtime`,
/// `react/jsx-dev-runtime`) are bound inside the closed-world module resolver
/// with zero filesystem, network, or process authority. Remote non-React
/// externals fail closed.
pub fn build_react_ssr(config: &ReactClientBuildConfig) -> BuildResult<ReactSsrBuild> {
    let captured = capture_react_module_graph(config, true)?;
    let envelope = execute_ssr_module_graph(&captured, config.max_output_bytes)?;
    let html_hash = ContentHash::compute(envelope.html.as_bytes());
    let graph_hash = ssr_graph_identity_hash(
        &captured.entry_asset,
        captured.config_hash,
        html_hash,
        &envelope.root_kind,
        envelope.element_count,
        &captured.runtime_builtins,
        &captured.modules,
    )?;
    let build = ReactSsrBuild {
        schema_version: REACT_SSR_BUILD_SCHEMA_VERSION.to_string(),
        entry_asset: captured.entry_asset,
        config_hash: captured.config_hash,
        graph_hash,
        html_hash,
        rendered_html: envelope.html,
        rendered_root_kind: envelope.root_kind,
        rendered_element_count: envelope.element_count,
        modules: captured.modules,
        runtime_builtins: captured.runtime_builtins,
    };
    build.verify_integrity()?;
    Ok(build)
}

/// Build a paired client ESM + native SSR hydration handoff over one verified
/// closed-world multi-file source graph (`bd-9vouw.509`).
pub fn build_react_hydration(config: &ReactClientBuildConfig) -> BuildResult<ReactHydrationBuild> {
    let client = build_react_client(config)?;
    let ssr = build_react_ssr(config)?;
    if client.modules.len() != ssr.modules.len()
        || client
            .modules
            .iter()
            .zip(&ssr.modules)
            .any(|(c, s)| c.source_path != s.source_path || c.source_hash != s.source_hash)
    {
        return Err(ReactClientBuildError::new(
            "FE-REACT-HYDRATION-DRIFT",
            "client and SSR module graphs diverged during hydration build",
        ));
    }
    let bootstrap_code = generate_hydration_bootstrap(&client, &ssr)?;
    CanonicalEs2020Parser
        .parse(bootstrap_code.as_str(), ParseGoal::Module)
        .map_err(|error| {
            ReactClientBuildError::new(
                "FE-REACT-HYDRATION-EMIT",
                format!("generated hydration bootstrap failed parse validation: {error}"),
            )
        })?;
    let bootstrap_hash = ContentHash::compute(bootstrap_code.as_bytes());
    let hydration_hash = hydration_identity_hash(
        HYDRATION_CONTAINER_ID,
        &client.entry_asset,
        HYDRATION_BOOTSTRAP_ASSET,
        client.graph_hash,
        ssr.graph_hash,
        ssr.html_hash,
        bootstrap_hash,
    )?;
    let index_html = generate_hydration_index_html(&client, &ssr, hydration_hash)?;
    if bootstrap_code.len().saturating_add(index_html.len()) > config.max_output_bytes {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "hydration handoff assets exceed the build budget",
        ));
    }
    let index_html_hash = ContentHash::compute(index_html.as_bytes());
    let build = ReactHydrationBuild {
        schema_version: REACT_HYDRATION_BUILD_SCHEMA_VERSION.to_string(),
        container_id: HYDRATION_CONTAINER_ID.to_string(),
        entry_asset: client.entry_asset.clone(),
        bootstrap_asset: HYDRATION_BOOTSTRAP_ASSET.to_string(),
        client_graph_hash: client.graph_hash,
        ssr_graph_hash: ssr.graph_hash,
        html_hash: ssr.html_hash,
        bootstrap_hash,
        index_html_hash,
        hydration_hash,
        bootstrap_code,
        index_html,
        client,
        ssr,
    };
    build.verify_integrity()?;
    Ok(build)
}

fn capture_react_module_graph(
    config: &ReactClientBuildConfig,
    ssr_mode: bool,
) -> BuildResult<CapturedReactGraph> {
    if config.max_modules == 0 || config.max_source_bytes == 0 || config.max_output_bytes == 0 {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "build budgets must be positive",
        ));
    }
    validate_externals(&config.externals)?;
    let root = config.project_root.canonicalize().map_err(|error| {
        ReactClientBuildError::new(
            "FE-REACT-BUILD-ROOT",
            format!("cannot resolve project root: {error}"),
        )
    })?;
    if !root.is_dir() {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-ROOT",
            "project root is not a directory",
        ));
    }
    let entry = confined_file(&config.entry, &root)?;
    if source_language(&entry)?.is_none() {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-FORMAT",
            "the React entry must be JavaScript or TypeScript; import JSON dependencies with type: 'json'",
        ));
    }
    let entry_name = source_name(&entry, &root)?;
    let mut queue = VecDeque::from([entry.clone()]);
    let mut queued = BTreeSet::from([entry]);
    let mut modules = BTreeMap::new();
    let mut runtime_builtins = BTreeSet::new();
    let mut source_bytes = 0usize;
    let mut output_bytes = 0usize;
    let mut resolver = DeterministicModuleResolver::new("/");

    while let Some(path) = queue.pop_front() {
        let name = source_name(&path, &root)?;
        let language = source_language(&path)?;
        let source = read_bounded_source(&path, config.max_source_bytes - source_bytes)?;
        source_bytes += source.len();
        let mut compile_config = config.compile.clone();
        compile_config.lowering_config.source_file = Some(name.clone());
        let (generated_code, source_map, syntax) = match language {
            Some(language) => {
                let compiled =
                    compile_react_module(&source, language, &compile_config).map_err(|error| {
                        ReactClientBuildError::new(
                            "FE-REACT-BUILD-COMPILE",
                            format!("{name}: {error}"),
                        )
                    })?;
                (
                    compiled.generated_code,
                    compiled.source_map,
                    ModuleSyntax::EsModule,
                )
            }
            None => {
                let (code, map) = compile_json_module(
                    &source,
                    &name,
                    compile_config.generate_source_maps,
                    config.max_output_bytes - output_bytes,
                )?;
                (code, map, ModuleSyntax::Json)
            }
        };
        let tree = CanonicalEs2020Parser
            .parse(generated_code.as_str(), ParseGoal::Module)
            .map_err(|error| {
                ReactClientBuildError::new("FE-REACT-BUILD-PARSE", format!("{name}: {error}"))
            })?;
        let mut expected_ast = serde_json::to_value(&tree).map_err(serialization_error)?;
        let mut imports = bounded_dynamic_imports(&generated_code, &expected_ast, &name)?;
        let mut edits = Vec::new();
        let mut dynamic_edits = Vec::new();
        let mut dynamic_targets = BTreeMap::new();
        let mut dependencies = Vec::new();
        let mut definition = ModuleDefinition::new(
            syntax,
            if syntax == ModuleSyntax::Json {
                source.clone()
            } else {
                generated_code.clone()
            },
        )
        .require_capability(RuntimeCapability::ModuleLoad)
        .with_provenance(name.clone());

        for statement in &tree.body {
            let (specifier, declaration, attributes, json_exports_valid) = match statement {
                Statement::Import(import) => (
                    import.source.as_str(),
                    Some(import_prefix(&import.clause)?),
                    &import.import_attributes,
                    json_import_exports_valid(&import.clause),
                ),
                Statement::Export(export) => match &export.kind {
                    ExportKind::NamedClause(clause) if clause.source().is_some() => (
                        clause.source().and_then(|source| source.as_str()),
                        Some(format!("export {} from ", clause.canonical_head())),
                        clause.import_attributes(),
                        json_reexport_exports_valid(clause.canonical_head()),
                    ),
                    _ => continue,
                },
                _ => continue,
            };
            let specifier = specifier.ok_or_else(|| {
                ReactClientBuildError::new(
                    "FE-REACT-BUILD-SPECIFIER",
                    format!("{name}: module specifier is not valid UTF-8"),
                )
            })?;
            let span = statement.span();
            imports.push(SourceImport {
                specifier: specifier.to_string(),
                span: usize::try_from(span.start_offset).map_err(|_| invalid_span())?
                    ..usize::try_from(span.end_offset).map_err(|_| invalid_span())?,
                declaration,
                attributes: attributes.clone(),
                json_exports_valid,
            });
        }
        imports.sort_unstable_by_key(|import| import.span.start);
        for import in imports {
            let specifier = import.specifier.as_str();
            let (target, emitted_specifier, external) = if ssr_mode
                && SSR_BUILTIN_REACT_SPECIFIERS.contains(&specifier)
            {
                validate_client_import(ModuleSyntax::EsModule, &import, &name)?;
                runtime_builtins.insert(specifier.to_string());
                (
                    format!("builtin:ssr:{specifier}"),
                    specifier.to_string(),
                    true,
                )
            } else if let Some(url) = config.externals.get(specifier) {
                if ssr_mode {
                    return Err(ReactClientBuildError::new(
                        "FE-REACT-SSR-EXTERNAL",
                        format!(
                            "{name}: offline SSR cannot execute remote external module '{specifier}' ({url}); restrict SSR imports to local modules or built-in React runtimes"
                        ),
                    ));
                }
                // We do not capture or verify external provider formats.
                // Never erase an attribute on an unverified external edge.
                validate_client_import(ModuleSyntax::EsModule, &import, &name)?;
                (url.clone(), specifier.to_string(), true)
            } else {
                let dependency = resolve_local_source(&path, specifier, &root)?;
                let dependency_syntax = if source_language(&dependency)?.is_none() {
                    ModuleSyntax::Json
                } else {
                    ModuleSyntax::EsModule
                };
                validate_client_import(dependency_syntax, &import, &name)?;
                let dependency_name = source_name(&dependency, &root)?;
                definition.dependencies.push(
                    ModuleDependency::new(format!("/{dependency_name}"), ImportStyle::Import)
                        .with_import_attributes(import.attributes.clone()),
                );
                if queued.insert(dependency.clone()) {
                    if queued.len() > config.max_modules {
                        return Err(ReactClientBuildError::new(
                            "FE-REACT-BUILD-LIMIT",
                            "module count exceeds the build budget",
                        ));
                    }
                    queue.push_back(dependency);
                }
                let target = asset_path(&dependency_name);
                let emitted = format!(
                    "./{}",
                    target.strip_prefix("modules/").expect("asset prefix")
                );
                (target, emitted, false)
            };
            dependencies.push(ReactClientDependency {
                specifier: specifier.to_string(),
                target,
                external,
            });
            let original = generated_code
                .get(import.span.clone())
                .ok_or_else(invalid_span)?;
            let newlines = line_offsets(original).len() - 1;
            let mut literal = js_string(&emitted_specifier)?;
            let replacement = if let Some(declaration) = import.declaration {
                // Keep physical line counts, then remap columns for unchanged code.
                format!("{declaration}{literal};{}", "\n".repeat(newlines))
            } else {
                // Preserve line continuations inside the literal, so neither
                // comments nor restricted productions change their position.
                literal.insert_str(literal.len() - 1, &"\\\n".repeat(newlines));
                dynamic_targets.insert(import.specifier, emitted_specifier);
                dynamic_edits.push(SourceEdit {
                    start: import.span.start,
                    end: import.span.end,
                    replacement: literal.clone(),
                });
                literal
            };
            edits.push(SourceEdit {
                start: import.span.start,
                end: import.span.end,
                replacement,
            });
        }
        if !dynamic_edits.is_empty() {
            verify_dynamic_import_edits(
                &generated_code,
                &mut expected_ast,
                &dynamic_edits,
                &dynamic_targets,
            )?;
        }
        let mut code = apply_edits(&generated_code, &edits)?;
        let asset = asset_path(&name);
        let source_map = source_map
            .as_deref()
            .map(|map| remap_source_map(map, &generated_code, &code, &edits, &asset))
            .transpose()?;
        if source_map.is_some() {
            code.push_str(&format!(
                "\n//# sourceMappingURL={}.map\n",
                asset.strip_prefix("modules/").expect("asset prefix")
            ));
        }
        // Check the complete delivered bytes as well, so declaration-span
        // or ImportCall reconstruction defects cannot emit invalid JavaScript.
        CanonicalEs2020Parser
            .parse(code.as_str(), ParseGoal::Module)
            .map_err(|error| {
                ReactClientBuildError::new("FE-REACT-BUILD-EMIT", format!("{name}: {error}"))
            })?;
        output_bytes = output_bytes
            .checked_add(code.len())
            .and_then(|total| total.checked_add(source_map.as_ref().map_or(0, String::len)))
            .ok_or_else(|| {
                ReactClientBuildError::new("FE-REACT-BUILD-LIMIT", "generated output size overflow")
            })?;
        if output_bytes > config.max_output_bytes {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-LIMIT",
                "generated output exceeds the build budget",
            ));
        }
        resolver
            .register_workspace_module(format!("/{name}"), definition)
            .map_err(|error| {
                ReactClientBuildError::new("FE-REACT-BUILD-RESOLVE", error.to_string())
            })?;
        modules.insert(
            name.clone(),
            ReactClientModuleAsset {
                source_path: name,
                asset_path: asset,
                output_hash: ContentHash::compute(code.as_bytes()),
                source_hash: ContentHash::compute(source.as_bytes()),
                code,
                source_map,
                dependencies,
            },
        );
    }

    // Exercise the same capability-aware closed-world resolver used by native
    // execution. Every local edge is re-authorized, including repeated edges
    // and cycles; filesystem discovery never stands in for this check.
    resolver
        .resolve_chain(
            &ModuleRequest::new(format!("/{entry_name}"), ImportStyle::Import),
            &ResolutionContext::new(
                if ssr_mode {
                    "react-ssr-build"
                } else {
                    "react-client-build"
                },
                "closed-world-graph",
                if ssr_mode {
                    "react-ssr-esm-v1"
                } else {
                    "react-client-esm-v1"
                },
            ),
            &CapabilityPolicyHook::new(BTreeSet::from([RuntimeCapability::ModuleLoad])),
        )
        .map_err(|error| ReactClientBuildError::new("FE-REACT-BUILD-RESOLVE", error.to_string()))?;

    let modules: Vec<_> = modules.into_values().collect();
    let entry_asset = asset_path(&entry_name);
    let config_identity = serde_json::to_vec(&(
        if ssr_mode {
            "franken-engine.react-ssr-build-config.v1"
        } else {
            "franken-engine.react-client-build-config.v1"
        },
        &config.compile,
        config.max_modules,
        config.max_source_bytes,
        config.max_output_bytes,
    ))
    .map_err(serialization_error)?;
    let config_hash = ContentHash::compute(&config_identity);
    Ok(CapturedReactGraph {
        entry_asset,
        config_hash,
        modules,
        runtime_builtins: runtime_builtins.into_iter().collect(),
    })
}

#[derive(Debug, Deserialize)]
struct SsrExecutionEnvelope {
    root_kind: String,
    html: String,
    element_count: u64,
}

const SSR_JSX_RUNTIME_SOURCE: &str = r#"
export const Fragment = "__FRANKEN_REACT_FRAGMENT__";
const ELEMENT_TAG = "__FRANKEN_REACT_ELEMENT__";
const MAX_RENDER_DEPTH = 256;
const VOID_TAGS = {
  area: true, base: true, br: true, col: true, embed: true, hr: true,
  img: true, input: true, link: true, meta: true, param: true,
  source: true, track: true, wbr: true
};
const BOOLEAN_ATTRS = {
  allowfullscreen: true, async: true, autofocus: true, autoplay: true,
  checked: true, controls: true, default: true, defer: true, disabled: true,
  formnovalidate: true, hidden: true, ismap: true, itemscope: true, loop: true,
  multiple: true, muted: true, nomodule: true, novalidate: true, open: true,
  playsinline: true, readonly: true, required: true, reversed: true,
  selected: true
};
const UNITLESS_STYLES = {
  animationIterationCount: true, columnCount: true, flex: true,
  flexGrow: true, flexShrink: true, fontWeight: true, lineHeight: true,
  opacity: true, order: true, orphans: true, widows: true, zIndex: true,
  zoom: true
};

export function jsx(type, config, maybeKey) {
  const props = {};
  let key = maybeKey === undefined ? null : String(maybeKey);
  if (config !== null && config !== undefined) {
    const keys = Object.keys(config);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k === "key") {
        if (config[k] !== undefined) {
          key = String(config[k]);
        }
      } else if (k !== "ref") {
        props[k] = config[k];
      }
    }
  }
  return { "$$typeof": ELEMENT_TAG, type: type, key: key, props: props };
}

export const jsxs = jsx;

export function jsxDEV(type, config, maybeKey) {
  return jsx(type, config, maybeKey);
}

export function createElement(type, config) {
  const props = {};
  let key = null;
  if (config !== null && config !== undefined) {
    const keys = Object.keys(config);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k === "key") {
        if (config[k] !== undefined) {
          key = String(config[k]);
        }
      } else if (k !== "ref") {
        props[k] = config[k];
      }
    }
  }
  const childCount = arguments.length - 2;
  if (childCount === 1) {
    props.children = arguments[2];
  } else if (childCount > 1) {
    const childArray = [];
    for (let i = 0; i < childCount; i++) {
      childArray.push(arguments[i + 2]);
    }
    props.children = childArray;
  }
  return { "$$typeof": ELEMENT_TAG, type: type, key: key, props: props };
}

export function isValidElement(value) {
  return value !== null && typeof value === "object" && value["$$typeof"] === ELEMENT_TAG;
}

export function cloneElement(element, config) {
  if (!isValidElement(element)) {
    throw new TypeError("cloneElement requires a valid React element");
  }
  const merged = {};
  if (element.props !== null && element.props !== undefined) {
    const existingKeys = Object.keys(element.props);
    for (let i = 0; i < existingKeys.length; i++) {
      merged[existingKeys[i]] = element.props[existingKeys[i]];
    }
  }
  let key = element.key;
  if (config !== null && config !== undefined) {
    const nextKeys = Object.keys(config);
    for (let i = 0; i < nextKeys.length; i++) {
      const k = nextKeys[i];
      if (k === "key" && config[k] !== undefined) {
        key = String(config[k]);
      } else if (k !== "ref") {
        merged[k] = config[k];
      }
    }
  }
  const childCount = arguments.length - 2;
  if (childCount === 1) {
    merged.children = arguments[2];
  } else if (childCount > 1) {
    const childArray = [];
    for (let i = 0; i < childCount; i++) {
      childArray.push(arguments[i + 2]);
    }
    merged.children = childArray;
  }
  return { "$$typeof": ELEMENT_TAG, type: element.type, key: key, props: merged };
}

function flattenChildren(input, out) {
  if (input === null || input === undefined || typeof input === "boolean") {
    return;
  }
  if (Array.isArray(input)) {
    for (let i = 0; i < input.length; i++) {
      flattenChildren(input[i], out);
    }
    return;
  }
  out.push(input);
}

export const Children = {
  toArray: function(children) {
    const out = [];
    flattenChildren(children, out);
    return out;
  },
  count: function(children) {
    const out = [];
    flattenChildren(children, out);
    return out.length;
  },
  map: function(children, fn) {
    if (children === null || children === undefined) {
      return children;
    }
    const items = [];
    flattenChildren(children, items);
    const out = [];
    for (let i = 0; i < items.length; i++) {
      out.push(fn(items[i], i));
    }
    return out;
  },
  forEach: function(children, fn) {
    if (children === null || children === undefined) {
      return;
    }
    const items = [];
    flattenChildren(children, items);
    for (let i = 0; i < items.length; i++) {
      fn(items[i], i);
    }
  },
  only: function(children) {
    if (!isValidElement(children)) {
      throw new TypeError("React.Children.only expected to receive a single React element child");
    }
    return children;
  }
};

function escapeHtml(text) {
  const s = String(text);
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const ch = s.charAt(i);
    if (ch === "&") {
      out += "&amp;";
    } else if (ch === "<") {
      out += "&lt;";
    } else if (ch === ">") {
      out += "&gt;";
    } else if (ch === "\"") {
      out += "&quot;";
    } else if (ch === "'") {
      out += "&#x27;";
    } else {
      out += ch;
    }
  }
  return out;
}

function isValidTagOrAttrName(name) {
  if (typeof name !== "string" || name.length === 0) {
    return false;
  }
  const first = name.charCodeAt(0);
  const firstAlpha = (first >= 65 && first <= 90) || (first >= 97 && first <= 122);
  if (!firstAlpha) {
    return false;
  }
  for (let i = 1; i < name.length; i++) {
    const code = name.charCodeAt(i);
    const ok =
      (code >= 65 && code <= 90) ||
      (code >= 97 && code <= 122) ||
      (code >= 48 && code <= 57) ||
      code === 45 ||
      code === 58 ||
      code === 95;
    if (!ok) {
      return false;
    }
  }
  return true;
}

function camelToKebab(name) {
  let out = "";
  for (let i = 0; i < name.length; i++) {
    const code = name.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      out += "-" + String.fromCharCode(code + 32);
    } else {
      out += name.charAt(i);
    }
  }
  return out;
}

function renderStyleObject(styleObj) {
  if (styleObj === null || typeof styleObj !== "object" || Array.isArray(styleObj)) {
    throw new TypeError("SSR style prop must be an object");
  }
  const keys = Object.keys(styleObj);
  let out = "";
  for (let i = 0; i < keys.length; i++) {
    const key = keys[i];
    const value = styleObj[key];
    if (value === null || value === undefined || typeof value === "boolean") {
      continue;
    }
    const cssName = key.indexOf("--") === 0 ? key : camelToKebab(key);
    let cssValue;
    if (typeof value === "number") {
      cssValue = value === 0 || UNITLESS_STYLES[key] ? String(value) : String(value) + "px";
    } else {
      cssValue = String(value);
    }
    if (out.length > 0) {
      out += ";";
    }
    out += cssName + ":" + cssValue;
  }
  return out;
}

function renderNode(node, depth, stats) {
  if (depth > MAX_RENDER_DEPTH) {
    throw new RangeError("SSR render exceeded maximum element depth");
  }
  if (node === null || node === undefined || typeof node === "boolean") {
    return "";
  }
  if (typeof node === "string" || typeof node === "number" || typeof node === "bigint") {
    return escapeHtml(node);
  }
  if (Array.isArray(node)) {
    let out = "";
    for (let i = 0; i < node.length; i++) {
      out += renderNode(node[i], depth + 1, stats);
    }
    return out;
  }
  if (!isValidElement(node)) {
    throw new TypeError("Objects are not valid as a React SSR child");
  }
  const type = node.type;
  const props = node.props || {};
  if (type === Fragment) {
    return renderNode(props.children, depth + 1, stats);
  }
  if (typeof type === "function") {
    const rendered = type(props);
    return renderNode(rendered, depth + 1, stats);
  }
  if (typeof type !== "string" || !isValidTagOrAttrName(type)) {
    throw new TypeError("Invalid React SSR element tag name");
  }
  stats.elementCount += 1;
  const tag = type;
  let attrs = "";
  let dangerousHtml = null;
  const keys = Object.keys(props);
  for (let i = 0; i < keys.length; i++) {
    const rawKey = keys[i];
    const val = props[rawKey];
    if (rawKey === "children" || rawKey === "key" || rawKey === "ref" || rawKey === "__source" || rawKey === "__self") {
      continue;
    }
    if (rawKey === "dangerouslySetInnerHTML") {
      if (val !== null && val !== undefined) {
        if (typeof val !== "object" || typeof val.__html !== "string") {
          throw new TypeError("dangerouslySetInnerHTML requires an object with string __html");
        }
        dangerousHtml = val.__html;
      }
      continue;
    }
    if (val === null || val === undefined || typeof val === "function") {
      continue;
    }
    if (rawKey === "style") {
      const styleStr = renderStyleObject(val);
      if (styleStr.length > 0) {
        attrs += " style=\"" + escapeHtml(styleStr) + "\"";
      }
      continue;
    }
    let attrName = rawKey;
    if (rawKey === "className") {
      attrName = "class";
    } else if (rawKey === "htmlFor") {
      attrName = "for";
    } else if (rawKey === "readOnly") {
      attrName = "readonly";
    } else if (rawKey === "tabIndex") {
      attrName = "tabindex";
    }
    if (!isValidTagOrAttrName(attrName)) {
      continue;
    }
    const lowerAttr = attrName.toLowerCase();
    if (BOOLEAN_ATTRS[lowerAttr]) {
      if (val === true || val === "" || val === attrName) {
        attrs += " " + lowerAttr + "=\"\"";
      }
      continue;
    }
    if (typeof val === "boolean") {
      if (lowerAttr.indexOf("aria-") === 0 || lowerAttr.indexOf("data-") === 0) {
        attrs += " " + attrName + "=\"" + (val ? "true" : "false") + "\"";
      }
      continue;
    }
    attrs += " " + attrName + "=\"" + escapeHtml(val) + "\"";
  }
  const isVoid = Boolean(VOID_TAGS[tag.toLowerCase()]);
  if (isVoid) {
    if (props.children !== undefined && props.children !== null) {
      throw new TypeError("Void HTML tag <" + tag + "> must not have children");
    }
    if (dangerousHtml !== null) {
      throw new TypeError("Void HTML tag <" + tag + "> must not set dangerouslySetInnerHTML");
    }
    return "<" + tag + attrs + "/>";
  }
  if (dangerousHtml !== null) {
    if (props.children !== undefined && props.children !== null) {
      throw new TypeError("Cannot set both children and dangerouslySetInnerHTML");
    }
    return "<" + tag + attrs + ">" + dangerousHtml + "</" + tag + ">";
  }
  const inner = renderNode(props.children, depth + 1, stats);
  return "<" + tag + attrs + ">" + inner + "</" + tag + ">";
}

export function __frankenRenderSsrEntry(entryNamespace) {
  let target;
  let rootKind;
  if (entryNamespace !== null && entryNamespace !== undefined && entryNamespace.default !== undefined) {
    if (typeof entryNamespace.default === "function") {
      rootKind = "function_component";
      target = entryNamespace.default({});
    } else if (isValidElement(entryNamespace.default)) {
      rootKind = "element";
      target = entryNamespace.default;
    } else {
      rootKind = "primitive";
      target = entryNamespace.default;
    }
  } else if (entryNamespace !== null && entryNamespace !== undefined && typeof entryNamespace.render === "function") {
    rootKind = "named_render";
    target = entryNamespace.render({});
  } else if (entryNamespace !== null && entryNamespace !== undefined && typeof entryNamespace.App === "function") {
    rootKind = "named_app";
    target = entryNamespace.App({});
  } else {
    throw new TypeError("SSR entry must export a default React element/component or a named render/App function");
  }
  const stats = { elementCount: 0 };
  const html = renderNode(target, 0, stats);
  return JSON.stringify({
    root_kind: rootKind,
    html: html,
    element_count: stats.elementCount
  });
}

export default {
  Fragment: Fragment,
  jsx: jsx,
  jsxs: jsxs,
  jsxDEV: jsxDEV,
  createElement: createElement,
  cloneElement: cloneElement,
  isValidElement: isValidElement,
  Children: Children,
  __frankenRenderSsrEntry: __frankenRenderSsrEntry
};
"#;

const SSR_JSX_DEV_RUNTIME_SOURCE: &str = r#"
import __rt from "react/jsx-runtime";
export const Fragment = __rt.Fragment;
export const jsx = __rt.jsx;
export const jsxs = __rt.jsxs;
export const jsxDEV = __rt.jsxDEV;
export const createElement = __rt.createElement;
export const cloneElement = __rt.cloneElement;
export const isValidElement = __rt.isValidElement;
export const Children = __rt.Children;
export const __frankenRenderSsrEntry = __rt.__frankenRenderSsrEntry;
export default __rt;
"#;

const SSR_REACT_MODULE_SOURCE: &str = r#"
import __rt from "react/jsx-runtime";
export const Fragment = __rt.Fragment;
export const jsx = __rt.jsx;
export const jsxs = __rt.jsxs;
export const jsxDEV = __rt.jsxDEV;
export const createElement = __rt.createElement;
export const cloneElement = __rt.cloneElement;
export const isValidElement = __rt.isValidElement;
export const Children = __rt.Children;
export default __rt;
"#;

const SSR_PRELUDE_SOURCE: &str = r#"
import React from "react";
globalThis.React = React;
"#;

fn execute_ssr_module_graph(
    captured: &CapturedReactGraph,
    max_output_bytes: usize,
) -> BuildResult<SsrExecutionEnvelope> {
    let mut resolver = DeterministicModuleResolver::new("/");
    for (specifier, source) in [
        ("react/jsx-runtime", SSR_JSX_RUNTIME_SOURCE),
        ("react/jsx-dev-runtime", SSR_JSX_DEV_RUNTIME_SOURCE),
        ("react", SSR_REACT_MODULE_SOURCE),
        (SSR_PRELUDE_SPECIFIER, SSR_PRELUDE_SOURCE),
    ] {
        resolver
            .register_external_module(
                specifier,
                ModuleDefinition::new(ModuleSyntax::EsModule, source)
                    .require_capability(RuntimeCapability::ModuleLoad)
                    .with_provenance(format!("builtin:ssr:{specifier}")),
            )
            .map_err(|error| {
                ReactClientBuildError::new(
                    "FE-REACT-SSR-RUNTIME",
                    format!("failed to register built-in SSR module '{specifier}': {error}"),
                )
            })?;
    }
    for module in &captured.modules {
        resolver
            .register_workspace_module(
                format!("/{}", module.asset_path),
                ModuleDefinition::new(ModuleSyntax::EsModule, module.code.clone())
                    .require_capability(RuntimeCapability::ModuleLoad)
                    .with_provenance(module.source_path.clone()),
            )
            .map_err(|error| {
                ReactClientBuildError::new(
                    "FE-REACT-SSR-RESOLVE",
                    format!(
                        "failed to register compiled SSR module '{}': {error}",
                        module.source_path
                    ),
                )
            })?;
    }
    let entry_specifier = js_string(&format!("/{}", captured.entry_asset))?;
    let runner_source = format!(
        "import \"{SSR_PRELUDE_SPECIFIER}\";\nimport * as __franken_entry from {entry_specifier};\nimport {{ __frankenRenderSsrEntry }} from \"react/jsx-runtime\";\nconst __franken_ssr_json = __frankenRenderSsrEntry(__franken_entry);\n__franken_ssr_json;\n"
    );
    resolver
        .register_workspace_module(
            SSR_RUNNER_MODULE_PATH,
            ModuleDefinition::new(ModuleSyntax::EsModule, runner_source)
                .require_capability(RuntimeCapability::ModuleLoad)
                .with_provenance("builtin:ssr:runner"),
        )
        .map_err(|error| {
            ReactClientBuildError::new(
                "FE-REACT-SSR-RUNTIME",
                format!("failed to register SSR runner module: {error}"),
            )
        })?;

    let policy = Arc::new(CapabilityPolicyHook::new(BTreeSet::from([
        RuntimeCapability::ModuleLoad,
    ])));
    let resolved_entry = resolver
        .resolve(
            &ModuleRequest::new(SSR_RUNNER_MODULE_PATH, ImportStyle::Import),
            &ResolutionContext::new("react-ssr-build", "ssr-entry", "react-ssr-esm-v1"),
            policy.as_ref(),
        )
        .map_err(|error| {
            ReactClientBuildError::new(
                "FE-REACT-SSR-RESOLVE",
                format!("failed to resolve SSR runner entry: {error}"),
            )
        })?;

    let installed =
        ExecutionModuleResolver::new(&resolved_entry.module.record.id, Arc::new(resolver), policy);
    let orchestrator_config = OrchestratorConfig {
        parse_goal: ParseGoal::Module,
        auto_size_register_window: true,
        policy_id: "react-ssr-build-v1".to_string(),
        ..OrchestratorConfig::default()
    };
    let evidence_authority = RuntimeEvidenceAuthority::generate_runtime_owned(
        format!(
            "franken-engine.react-ssr-build.{}",
            &captured.config_hash.to_hex()[..16]
        ),
        orchestrator_config.epoch,
        1,
        None,
    )
    .map_err(|error| {
        ReactClientBuildError::new(
            "FE-REACT-SSR-RUNTIME",
            format!("failed to initialize SSR evidence authority: {error}"),
        )
    })?;
    let mut orchestrator = ExecutionOrchestrator::try_new_with_runtime_config_and_authority(
        orchestrator_config,
        RuntimeConfig::default(),
        AmbientAuthorityGrant::DenyAll,
        evidence_authority,
    )
    .map_err(|error| {
        ReactClientBuildError::new(
            "FE-REACT-SSR-RUNTIME",
            format!("failed to initialize SSR execution orchestrator: {error}"),
        )
    })?;
    let package = ExtensionPackage {
        extension_id: "react-ssr-build".to_string(),
        source: String::new(),
        source_file: None,
        module_root: None,
        capabilities: vec!["module_load".to_string(), "builtin".to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    };
    let result = orchestrator
        .execute_resolved_entry_with_resolver(&package, &resolved_entry, installed)
        .map_err(|error| {
            ReactClientBuildError::new(
                "FE-REACT-SSR-EXECUTION",
                format!("SSR execution failed: {error}"),
            )
        })?;
    if result.containment_action != crate::expected_loss_selector::ContainmentAction::Allow {
        return Err(ReactClientBuildError::new(
            "FE-REACT-SSR-CONTAINED",
            format!(
                "SSR execution was contained ({:?}); refusing to publish rendered HTML",
                result.containment_action
            ),
        ));
    }
    let envelope: SsrExecutionEnvelope =
        serde_json::from_str(&result.execution_value).map_err(|error| {
            ReactClientBuildError::new(
                "FE-REACT-SSR-OUTPUT",
                format!("SSR runner produced invalid output envelope: {error}"),
            )
        })?;
    if envelope.html.len() > max_output_bytes {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "rendered SSR HTML exceeds the build output budget",
        ));
    }
    Ok(envelope)
}

fn generate_hydration_bootstrap(
    client: &ReactClientBuild,
    ssr: &ReactSsrBuild,
) -> BuildResult<String> {
    let entry_literal = js_string(&format!("./{}", client.entry_asset))?;
    let container_literal = js_string(HYDRATION_CONTAINER_ID)?;
    let has_react_dom_client = client.import_map.contains_key("react-dom/client");
    let has_react = client.import_map.contains_key("react");
    let mut code = String::new();
    code.push_str(&format!("import * as entryModule from {entry_literal};\n"));
    if has_react_dom_client {
        code.push_str("import { hydrateRoot } from \"react-dom/client\";\n");
    }
    if has_react {
        code.push_str("import { createElement } from \"react\";\n");
    }
    code.push_str(&format!(
        "export const HYDRATION_CONTAINER_ID = {container_literal};\n"
    ));
    code.push_str(&format!(
        "export const EXPECTED_CLIENT_GRAPH_HASH = {};\n",
        js_string(&client.graph_hash.to_hex())?
    ));
    code.push_str(&format!(
        "export const EXPECTED_SSR_GRAPH_HASH = {};\n",
        js_string(&ssr.graph_hash.to_hex())?
    ));
    code.push_str(&format!(
        "export const EXPECTED_HTML_HASH = {};\n",
        js_string(&ssr.html_hash.to_hex())?
    ));
    code.push_str(
        r#"export function readHydrationPayload(doc) {
  const targetDoc = doc || (typeof document !== "undefined" ? document : null);
  if (!targetDoc) {
    throw new Error("Hydration bootstrap requires a DOM document");
  }
  const script = targetDoc.getElementById("__FRANKEN_HYDRATION_DATA__");
  if (!script || typeof script.textContent !== "string") {
    throw new Error("Missing __FRANKEN_HYDRATION_DATA__ script payload");
  }
  const payload = JSON.parse(script.textContent);
  const container = targetDoc.getElementById(HYDRATION_CONTAINER_ID);
  if (!container) {
    throw new Error("Missing hydration container #" + HYDRATION_CONTAINER_ID);
  }
  const attrHash = container.getAttribute("data-franken-hydration-hash");
  if (attrHash !== payload.hydration_hash) {
    throw new Error("Hydration container hash mismatch: DOM does not match manifest");
  }
  if (
    payload.client_graph_hash !== EXPECTED_CLIENT_GRAPH_HASH ||
    payload.ssr_graph_hash !== EXPECTED_SSR_GRAPH_HASH ||
    payload.html_hash !== EXPECTED_HTML_HASH
  ) {
    throw new Error("Hydration payload graph hashes do not match client bootstrap");
  }
  return { container: container, payload: payload, entry: entryModule };
}
"#,
    );
    if has_react_dom_client {
        if has_react {
            code.push_str(
                r#"export function hydrateApplication(doc) {
  const handoff = readHydrationPayload(doc);
  const exported = handoff.entry.default !== undefined ? handoff.entry.default : (handoff.entry.App || handoff.entry.render);
  const rootElement = typeof exported === "function" ? createElement(exported, {}) : exported;
  return hydrateRoot(handoff.container, rootElement);
}
if (typeof document !== "undefined") {
  hydrateApplication(document);
}
"#,
            );
        } else {
            code.push_str(
                r#"export function hydrateApplication(doc) {
  const handoff = readHydrationPayload(doc);
  const exported = handoff.entry.default !== undefined ? handoff.entry.default : (handoff.entry.App || handoff.entry.render);
  const rootElement = typeof exported === "function" ? exported({}) : exported;
  return hydrateRoot(handoff.container, rootElement);
}
if (typeof document !== "undefined") {
  hydrateApplication(document);
}
"#,
            );
        }
    } else {
        code.push_str(
            r#"export function createHydrationHandoff(doc) {
  return readHydrationPayload(doc);
}
"#,
        );
    }
    Ok(code)
}

fn generate_hydration_index_html(
    client: &ReactClientBuild,
    ssr: &ReactSsrBuild,
    hydration_hash: ContentHash,
) -> BuildResult<String> {
    let import_map = serde_json::to_string_pretty(&serde_json::json!({
        "imports": client.import_map,
    }))
    .map_err(serialization_error)?;
    let inline_map = escape_inline_script_json(&import_map);
    let payload = serde_json::to_string(&serde_json::json!({
        "schema_version": REACT_HYDRATION_BUILD_SCHEMA_VERSION,
        "container_id": HYDRATION_CONTAINER_ID,
        "entry_asset": client.entry_asset,
        "bootstrap_asset": HYDRATION_BOOTSTRAP_ASSET,
        "client_graph_hash": client.graph_hash.to_hex(),
        "ssr_graph_hash": ssr.graph_hash.to_hex(),
        "html_hash": ssr.html_hash.to_hex(),
        "hydration_hash": hydration_hash.to_hex(),
        "rendered_root_kind": ssr.rendered_root_kind,
        "rendered_element_count": ssr.rendered_element_count,
    }))
    .map_err(serialization_error)?;
    let inline_payload = escape_inline_script_json(&payload);
    let bootstrap_url = HYDRATION_BOOTSTRAP_ASSET
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    Ok(format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>FrankenEngine React app</title>\n<script type=\"importmap\">{inline_map}</script>\n</head>\n<body>\n<div id=\"{HYDRATION_CONTAINER_ID}\" data-franken-hydration-hash=\"{}\">{}</div>\n<script id=\"__FRANKEN_HYDRATION_DATA__\" type=\"application/json\">{inline_payload}</script>\n<script type=\"module\" src=\"./{bootstrap_url}\"></script>\n</body>\n</html>\n",
        hydration_hash.to_hex(),
        ssr.rendered_html,
    ))
}

fn escape_inline_script_json(raw: &str) -> String {
    raw.replace('&', "\\u0026")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
}

fn ssr_graph_identity_hash(
    entry: &str,
    config_hash: ContentHash,
    html_hash: ContentHash,
    rendered_root_kind: &str,
    rendered_element_count: u64,
    runtime_builtins: &[String],
    modules: &[ReactClientModuleAsset],
) -> BuildResult<ContentHash> {
    serde_json::to_vec(&(
        REACT_SSR_BUILD_SCHEMA_VERSION,
        entry,
        config_hash,
        html_hash,
        rendered_root_kind,
        rendered_element_count,
        runtime_builtins,
        modules,
    ))
    .map(|bytes| ContentHash::compute(&bytes))
    .map_err(serialization_error)
}

fn hydration_identity_hash(
    container_id: &str,
    entry_asset: &str,
    bootstrap_asset: &str,
    client_graph_hash: ContentHash,
    ssr_graph_hash: ContentHash,
    html_hash: ContentHash,
    bootstrap_hash: ContentHash,
) -> BuildResult<ContentHash> {
    serde_json::to_vec(&(
        REACT_HYDRATION_BUILD_SCHEMA_VERSION,
        container_id,
        entry_asset,
        bootstrap_asset,
        client_graph_hash,
        ssr_graph_hash,
        html_hash,
        bootstrap_hash,
    ))
    .map(|bytes| ContentHash::compute(&bytes))
    .map_err(serialization_error)
}

fn graph_identity_hash(
    entry: &str,
    config_hash: ContentHash,
    externals: &BTreeMap<String, String>,
    modules: &[ReactClientModuleAsset],
) -> BuildResult<ContentHash> {
    serde_json::to_vec(&(
        REACT_CLIENT_BUILD_SCHEMA_VERSION,
        entry,
        config_hash,
        externals,
        modules,
    ))
    .map(|bytes| ContentHash::compute(&bytes))
    .map_err(serialization_error)
}

fn validate_externals(externals: &BTreeMap<String, String>) -> BuildResult<()> {
    for (specifier, target) in externals {
        if specifier.is_empty()
            || specifier.starts_with('.')
            || specifier.starts_with('/')
            || specifier.ends_with('/')
            || specifier.contains(':')
            || specifier.chars().any(char::is_control)
        {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-EXTERNAL",
                "external keys must be exact bare module specifiers without URL schemes or a trailing slash",
            ));
        }
        let url = url::Url::parse(target).map_err(|error| {
            ReactClientBuildError::new(
                "FE-REACT-BUILD-EXTERNAL",
                format!("{specifier}: invalid provider URL: {error}"),
            )
        })?;
        let loopback = url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback))
            || url.host_str().is_none()
            || !url.username().is_empty()
            || url.password().is_some()
            || target.chars().any(char::is_control)
        {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-EXTERNAL",
                format!(
                    "{specifier}: use an explicit HTTPS module URL (HTTP is restricted to loopback) without credentials",
                ),
            ));
        }
    }
    Ok(())
}

fn source_name(path: &Path, root: &Path) -> BuildResult<String> {
    let relative = path.strip_prefix(root).map_err(|_| outside_root())?;
    let components = relative
        .components()
        .map(|component| match component {
            Component::Normal(value) => value.to_str().ok_or_else(|| {
                ReactClientBuildError::new("FE-REACT-BUILD-PATH", "source path is not valid UTF-8")
            }),
            _ => Err(outside_root()),
        })
        .collect::<BuildResult<Vec<_>>>()?;
    Ok(components.join("/"))
}

fn confined_file(path: &Path, root: &Path) -> BuildResult<PathBuf> {
    let canonical = path.canonicalize().map_err(|error| {
        ReactClientBuildError::new(
            "FE-REACT-BUILD-MISSING",
            format!("cannot read module {}: {error}", path.display()),
        )
    })?;
    if !canonical.starts_with(root) {
        return Err(outside_root());
    }
    if !canonical.is_file() {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-FORMAT",
            "module source must be a regular file",
        ));
    }
    let _ = source_language(&canonical)?;
    Ok(canonical)
}

fn outside_root() -> ReactClientBuildError {
    ReactClientBuildError::new(
        "FE-REACT-BUILD-ROOT",
        "module resolution escapes the explicit project root",
    )
}

fn validate_client_import(
    syntax: ModuleSyntax,
    import: &SourceImport,
    referrer: &str,
) -> BuildResult<()> {
    validate_import_attributes(ImportStyle::Import, syntax, &import.attributes).map_err(
        |error| {
            ReactClientBuildError::new(
                "FE-REACT-BUILD-ATTRIBUTES",
                format!("{referrer}: {}: {error}", import.specifier),
            )
        },
    )?;
    if syntax == ModuleSyntax::Json && !import.json_exports_valid {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-EXPORT",
            format!(
                "{referrer}: JSON module '{}' exports only default",
                import.specifier
            ),
        ));
    }
    Ok(())
}

fn json_import_exports_valid(clause: &ImportClause) -> bool {
    match clause {
        ImportClause::Named { specifiers } | ImportClause::DefaultAndNamed { specifiers, .. } => {
            specifiers
                .iter()
                .all(|specifier| specifier.import_name == "default")
        }
        _ => true,
    }
}

fn json_reexport_exports_valid(head: &str) -> bool {
    if head == "*" || head.starts_with("* as ") {
        return true;
    }
    // This is a parser-validated canonical head. Encoded string export names
    // contain no commas or spaces, as documented by encode_module_export_name.
    head.strip_prefix('{')
        .and_then(|head| head.strip_suffix('}'))
        .is_some_and(|head| {
            head.split(',').all(|specifier| {
                specifier
                    .split_whitespace()
                    .next()
                    .is_none_or(|name| crate::parser::decode_module_export_name(name) == "default")
            })
        })
}

/// Validate data without materializing a serde value tree, then preserve its
/// literal spellings in a default-only ES module. JSON string escapes may
/// contain lone surrogates, numbers may overflow to infinity, and `-0` must
/// retain its sign. Roundtripping through serde_json::Value would lose those
/// distinctions. Computed property keys give every JSON object member ordinary
/// data-property semantics, including duplicate and escaped `__proto__` keys.
/// No mutable guest JSON.parse/Object helper participates in evaluation.
fn compile_json_module(
    source: &str,
    name: &str,
    generate_source_maps: bool,
    output_budget: usize,
) -> BuildResult<(String, Option<String>)> {
    let mut decoder = serde_json::Deserializer::from_str(source);
    serde::de::IgnoredAny::deserialize(&mut decoder)
        .and_then(|_| decoder.end())
        .map_err(|error| {
            ReactClientBuildError::new("FE-REACT-BUILD-JSON", format!("{name}: {error}"))
        })?;

    let append = |output: &mut String, text: &str| -> BuildResult<()> {
        if text.len() > output_budget.saturating_sub(output.len()) {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-LIMIT",
                "generated JSON module exceeds the build budget",
            ));
        }
        output.push_str(text);
        Ok(())
    };
    let mut code = String::new();
    append(&mut code, "const __franken_json = (\n")?;
    let bytes = source.as_bytes();
    let mut cursor = 0;
    let mut copied = 0;
    while cursor < bytes.len() {
        if bytes[cursor] != b'"' {
            cursor += 1;
            continue;
        }
        let start = cursor;
        cursor += 1;
        while bytes[cursor] != b'"' {
            cursor += if bytes[cursor] == b'\\' { 2 } else { 1 };
        }
        cursor += 1;
        let mut following = cursor;
        while bytes
            .get(following)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            following += 1;
        }
        if bytes.get(following) == Some(&b':') {
            append(&mut code, &source[copied..start])?;
            append(&mut code, "[")?;
            append(&mut code, &source[start..cursor])?;
            append(&mut code, "]")?;
            copied = cursor;
        }
    }
    append(&mut code, &source[copied..])?;
    append(&mut code, "\n);\nexport default __franken_json;\n")?;

    let map = generate_source_maps
        .then(|| {
            // The wrapper has no source location. Line-start mappings point into
            // the unchanged JSON lines; inserted key brackets map to the same key.
            let mut mappings = String::from(";AAAA");
            for offset in line_offsets(source).into_iter().skip(1) {
                // EOF after a terminator has no source character to map.
                // In particular, a trailing CR combines with the wrapper's
                // leading LF; mapping that empty line would mark `);` as JSON.
                if offset == source.len() {
                    break;
                }
                mappings.push_str(";AACA");
            }
            serde_json::to_string(&serde_json::json!({
                "version": 3,
                "sources": [name],
                "sourcesContent": [source],
                "names": [],
                "mappings": mappings,
            }))
            .map_err(serialization_error)
        })
        .transpose()?;
    if map.as_ref().map_or(0, String::len) > output_budget.saturating_sub(code.len()) {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "generated JSON source map exceeds the build budget",
        ));
    }
    Ok((code, map))
}

/// `None` is a JSON data module, which bypasses JavaScript/TypeScript parsing
/// until its validated data has been emitted as a default-only ESM asset.
fn source_language(path: &Path) -> BuildResult<Option<ReactInputLanguage>> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("ts" | "tsx" | "mts") => Ok(Some(ReactInputLanguage::Tsx)),
        Some("js" | "jsx" | "mjs") => Ok(Some(ReactInputLanguage::Jsx)),
        Some("json") => Ok(None),
        _ => Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-FORMAT",
            format!(
                "{}: client builds accept local ESM JS/JSX/TS/TSX and explicitly typed JSON dependencies; CommonJS and other non-code assets are unsupported",
                path.display(),
            ),
        )),
    }
}

fn resolve_local_source(referrer: &Path, specifier: &str, root: &Path) -> BuildResult<PathBuf> {
    if !(specifier.starts_with("./") || specifier.starts_with("../")) {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-EXTERNAL",
            format!(
                "unresolved external '{specifier}'; declare --external {specifier}=<HTTP(S)-module-URL> or use a relative local ESM import",
            ),
        ));
    }
    if specifier.contains(['\\', '?', '#', '%']) || specifier.chars().any(char::is_control) {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-SPECIFIER",
            format!("unsupported local module URL '{specifier}'"),
        ));
    }
    let candidate = referrer.parent().ok_or_else(outside_root)?.join(specifier);
    if candidate.is_file() {
        return confined_file(&candidate, root);
    }
    if candidate.extension().is_some() {
        return confined_file(&candidate, root);
    }
    let mut matches = BTreeSet::new();
    for extension in EXTENSIONS {
        for path in [
            candidate.with_extension(extension),
            candidate.join(format!("index.{extension}")),
        ] {
            if path.is_file() {
                matches.insert(confined_file(&path, root)?);
            }
        }
    }
    match matches.len() {
        1 => Ok(matches.into_iter().next().expect("one match")),
        0 => Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-MISSING",
            format!("cannot resolve '{specifier}' from {}", referrer.display()),
        )),
        _ => Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-AMBIGUOUS",
            format!("'{specifier}' matches multiple modules; specify the file extension"),
        )),
    }
}

fn read_bounded_source(path: &Path, remaining: usize) -> BuildResult<String> {
    let file = File::open(path)
        .map_err(|error| ReactClientBuildError::new("FE-REACT-BUILD-READ", error.to_string()))?;
    if file
        .metadata()
        .map_err(|error| ReactClientBuildError::new("FE-REACT-BUILD-READ", error.to_string()))?
        .len()
        > remaining as u64
    {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "source bytes exceed the build budget",
        ));
    }
    let mut bytes = Vec::new();
    file.take((remaining as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| ReactClientBuildError::new("FE-REACT-BUILD-READ", error.to_string()))?;
    if bytes.len() > remaining {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "source grew beyond the build budget while reading",
        ));
    }
    String::from_utf8(bytes).map_err(|_| {
        ReactClientBuildError::new("FE-REACT-BUILD-READ", "module source must be UTF-8")
    })
}

fn asset_path(name: &str) -> String {
    format!(
        "modules/{}.mjs",
        ContentHash::compute(name.as_bytes()).to_hex()
    )
}

fn import_prefix(clause: &ImportClause) -> BuildResult<String> {
    let named = |specifiers: &[crate::ast::ImportSpecifier]| -> BuildResult<String> {
        Ok(format!(
            "{{ {} }}",
            specifiers
                .iter()
                .map(|specifier| {
                    Ok(format!(
                        "{} as {}",
                        js_string(&specifier.import_name)?,
                        specifier.local_name
                    ))
                })
                .collect::<BuildResult<Vec<_>>>()?
                .join(", ")
        ))
    };
    Ok(match clause {
        ImportClause::SideEffect => "import ".to_string(),
        ImportClause::Default { local } => format!("import {local} from "),
        ImportClause::Namespace { local } => format!("import * as {local} from "),
        ImportClause::Named { specifiers } => format!("import {} from ", named(specifiers)?),
        ImportClause::DefaultAndNamed {
            default,
            specifiers,
        } => format!("import {default}, {} from ", named(specifiers)?),
        ImportClause::DefaultAndNamespace { default, namespace } => {
            format!("import {default}, * as {namespace} from ")
        }
    })
}

/// Validate the whole AST first; lexical candidates are never permission to
/// broaden the closed graph. Calls' parser spans currently name the enclosing
/// expression, so the shared JavaScript scanner supplies exact byte ranges.
fn bounded_dynamic_imports(
    source: &str,
    ast: &serde_json::Value,
    name: &str,
) -> BuildResult<Vec<SourceImport>> {
    let mut expected = BTreeMap::new();
    collect_bounded_imports(ast, name, &mut expected)?;
    if expected.is_empty() {
        return Ok(Vec::new());
    }
    let candidates = import_call_candidates(source)
        .map_err(|error| ReactClientBuildError::new("FE-REACT-BUILD-SPAN", error.to_string()))?;
    let mut observed = BTreeMap::new();
    let mut imports = Vec::new();
    for range in candidates {
        let text = source.get(range.clone()).ok_or_else(invalid_span)?;
        // A method named import can be a lexical candidate, but cannot have
        // a string literal as its parameter. Keep only standalone ImportCalls.
        let Ok(tree) = CanonicalEs2020Parser.parse(text, crate::ast::ParseGoal::Module) else {
            continue;
        };
        let [Statement::Expression(statement)] = tree.body.as_slice() else {
            continue;
        };
        let Expression::Call {
            callee, arguments, ..
        } = &statement.expression
        else {
            continue;
        };
        let [Expression::StringLiteral(specifier)] = arguments.as_slice() else {
            continue;
        };
        if !matches!(callee.as_ref(), Expression::Identifier(identifier) if identifier == "import")
        {
            continue;
        }
        let Some(specifier) = specifier
            .as_str()
            .filter(|specifier| expected.contains_key(*specifier))
        else {
            continue;
        };
        let literal = dynamic_import_literal_span(text)?;
        *observed.entry(specifier.to_string()).or_insert(0usize) += 1;
        imports.push(SourceImport {
            specifier: specifier.to_string(),
            span: range.start + literal.start..range.start + literal.end,
            declaration: None,
            attributes: ImportAttributes::default(),
            json_exports_valid: true,
        });
    }
    if observed != expected {
        return Err(invalid_span());
    }
    Ok(imports)
}

fn collect_bounded_imports(
    value: &serde_json::Value,
    name: &str,
    imports: &mut BTreeMap<String, usize>,
) -> BuildResult<()> {
    match value {
        serde_json::Value::Object(fields) => {
            if let Some(call) = fields.get("Call")
                && call
                    .pointer("/callee/Identifier")
                    .and_then(serde_json::Value::as_str)
                    == Some("import")
            {
                let arguments = call.get("arguments").and_then(serde_json::Value::as_array);
                let literal = arguments
                    .filter(|arguments| arguments.len() == 1)
                    .and_then(|arguments| arguments[0].get("StringLiteral"));
                let Some(literal) = literal else {
                    return Err(ReactClientBuildError::new(
                        "FE-REACT-BUILD-DYNAMIC",
                        format!(
                            "{name}: import() requires one string literal and no options in a closed-world ESM client build"
                        ),
                    ));
                };
                let specifier: crate::js_string::JsString =
                    serde_json::from_value(literal.clone()).map_err(serialization_error)?;
                let specifier = specifier.as_str().ok_or_else(|| {
                    ReactClientBuildError::new(
                        "FE-REACT-BUILD-SPECIFIER",
                        format!("{name}: module specifier is not valid UTF-8"),
                    )
                })?;
                *imports.entry(specifier.to_string()).or_insert(0) += 1;
                return Ok(());
            }
            if let Some(identifier) = fields.get("Identifier").and_then(serde_json::Value::as_str)
                && matches!(identifier, "require" | "module" | "exports" | "import")
            {
                return Err(ReactClientBuildError::new(
                    "FE-REACT-BUILD-DYNAMIC",
                    format!(
                        "{name}: CommonJS bindings and unbounded imports are unsupported in a closed-world ESM client build ({identifier})",
                    ),
                ));
            }
            for (key, child) in fields {
                // Noncomputed property names are not identifier reads.
                if matches!(key.as_str(), "property" | "key")
                    && fields.get("computed") == Some(&serde_json::Value::Bool(false))
                {
                    continue;
                }
                collect_bounded_imports(child, name, imports)?;
            }
        }
        serde_json::Value::Array(values) => {
            for child in values {
                collect_bounded_imports(child, name, imports)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The AST has already proved this is import() with one string literal.
/// Locate that literal inside the exact lexical call range, keeping its
/// surrounding comments and redundant parentheses unchanged.
fn dynamic_import_literal_span(source: &str) -> BuildResult<std::ops::Range<usize>> {
    fn skip_trivia(source: &str, cursor: &mut usize) -> BuildResult<()> {
        loop {
            let rest = source.get(*cursor..).ok_or_else(invalid_span)?;
            if rest.starts_with("/*") {
                *cursor += rest.find("*/").ok_or_else(invalid_span)? + 2;
            } else if rest.starts_with("//") {
                *cursor += rest
                    .find(['\r', '\n', '\u{2028}', '\u{2029}'])
                    .unwrap_or(rest.len());
            } else if let Some(ch) = rest.chars().next()
                && (ch.is_whitespace() || ch == '\u{feff}')
            {
                *cursor += ch.len_utf8();
            } else {
                return Ok(());
            }
        }
    }

    let mut cursor = "import".len();
    skip_trivia(source, &mut cursor)?;
    if source.as_bytes().get(cursor) != Some(&b'(') {
        return Err(invalid_span());
    }
    loop {
        cursor += 1;
        skip_trivia(source, &mut cursor)?;
        if source.as_bytes().get(cursor) != Some(&b'(') {
            break;
        }
    }
    let start = cursor;
    let quote = *source.as_bytes().get(cursor).ok_or_else(invalid_span)?;
    if !matches!(quote, b'\'' | b'"') {
        return Err(invalid_span());
    }
    cursor += 1;
    while let Some(&byte) = source.as_bytes().get(cursor) {
        cursor += 1;
        if byte == b'\\' {
            cursor += 1;
        } else if byte == quote {
            return Ok(start..cursor);
        }
    }
    Err(invalid_span())
}

/// Even a lexically plausible range cannot change another expression. Compare
/// the full AST after only dynamic edits against the exact permitted literal
/// substitutions, ignoring source positions that necessarily moved.
fn verify_dynamic_import_edits(
    source: &str,
    expected: &mut serde_json::Value,
    edits: &[SourceEdit],
    targets: &BTreeMap<String, String>,
) -> BuildResult<()> {
    let rewritten = apply_edits(source, edits)?;
    let actual = CanonicalEs2020Parser
        .parse(rewritten.as_str(), crate::ast::ParseGoal::Module)
        .map_err(|_| invalid_span())?;
    let mut actual = serde_json::to_value(actual).map_err(serialization_error)?;
    normalize_dynamic_import_ast(expected, targets);
    normalize_dynamic_import_ast(&mut actual, &BTreeMap::new());
    if *expected != actual {
        return Err(invalid_span());
    }
    Ok(())
}

fn normalize_dynamic_import_ast(value: &mut serde_json::Value, targets: &BTreeMap<String, String>) {
    match value {
        serde_json::Value::Object(fields) => {
            fields.remove("span");
            if let Some(call) = fields.get_mut("Call")
                && call
                    .pointer("/callee/Identifier")
                    .and_then(serde_json::Value::as_str)
                    == Some("import")
                && let Some(target) = call
                    .pointer("/arguments/0/StringLiteral")
                    .and_then(serde_json::Value::as_str)
                    .and_then(|specifier| targets.get(specifier))
            {
                call["arguments"][0]["StringLiteral"] = serde_json::Value::String(target.clone());
            }
            for child in fields.values_mut() {
                normalize_dynamic_import_ast(child, targets);
            }
        }
        serde_json::Value::Array(values) => {
            for child in values {
                normalize_dynamic_import_ast(child, targets);
            }
        }
        _ => {}
    }
}

fn apply_edits(source: &str, edits: &[SourceEdit]) -> BuildResult<String> {
    let mut output = String::new();
    let mut copied = 0;
    for edit in edits {
        if edit.start < copied || edit.end < edit.start {
            return Err(invalid_span());
        }
        output.push_str(source.get(copied..edit.start).ok_or_else(invalid_span)?);
        output.push_str(&edit.replacement);
        copied = edit.end;
    }
    output.push_str(source.get(copied..).ok_or_else(invalid_span)?);
    Ok(output)
}

fn invalid_span() -> ReactClientBuildError {
    ReactClientBuildError::new(
        "FE-REACT-BUILD-SPAN",
        "native parser and lexical scanner disagree on a module import span",
    )
}

fn serialization_error(error: serde_json::Error) -> ReactClientBuildError {
    ReactClientBuildError::new("FE-REACT-BUILD-ENCODING", error.to_string())
}

fn js_string(value: &str) -> BuildResult<String> {
    serde_json::to_string(value).map_err(serialization_error)
}

/// Rewrite only generated positions in a v3 source map. Source indices,
/// original positions, and optional names remain unchanged. Mappings inside
/// reconstructed import declarations are terminated by unmapped segments
/// rather than inheriting the preceding statement's source position.
fn remap_source_map(
    map: &str,
    original: &str,
    generated: &str,
    edits: &[SourceEdit],
    asset: &str,
) -> BuildResult<String> {
    let mut map: serde_json::Value = serde_json::from_str(map).map_err(serialization_error)?;
    let mappings = map
        .get("mappings")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            ReactClientBuildError::new(
                "FE-REACT-BUILD-MAP",
                "compiler source map is missing mappings",
            )
        })?;
    let mut source_index = 0i64;
    let mut source_line = 0i64;
    let mut source_column = 0i64;
    let mut name_index = 0i64;
    let mut segments = BTreeMap::<usize, Vec<Vec<i64>>>::new();
    let original_lines = line_offsets(original);
    let generated_lines = line_offsets(generated);
    let mut edit_prefixes = vec![(0usize, 0usize)];
    for edit in edits {
        let (removed, added) = *edit_prefixes.last().expect("initial prefix");
        edit_prefixes.push((
            removed + edit.end - edit.start,
            added + edit.replacement.len(),
        ));
    }
    for (line, encoded_line) in mappings.split(';').enumerate() {
        let mut column = 0i64;
        for encoded in encoded_line
            .split(',')
            .filter(|segment| !segment.is_empty())
        {
            let values = decode_vlq(encoded)?;
            if !matches!(values.len(), 1 | 4 | 5) {
                return Err(invalid_map());
            }
            column += values[0];
            if values.len() >= 4 {
                source_index += values[1];
                source_line += values[2];
                source_column += values[3];
            }
            if values.len() == 5 {
                name_index += values[4];
            }
            let offset = line_column_offset(original, &original_lines, line, column)?;
            let Some(offset) = remap_offset(offset, edits, &edit_prefixes) else {
                continue;
            };
            let (new_line, new_column) = offset_line_column(generated, &generated_lines, offset)?;
            let mut segment = vec![new_column as i64];
            if values.len() >= 4 {
                segment.extend([source_index, source_line, source_column]);
            }
            if values.len() == 5 {
                segment.push(name_index);
            }
            segments.entry(new_line).or_default().push(segment);
        }
    }
    for (index, edit) in edits.iter().enumerate() {
        let (removed, added) = edit_prefixes[index];
        let offset = edit.start - removed + added;
        let (line, column) = offset_line_column(generated, &generated_lines, offset)?;
        segments.entry(line).or_default().push(vec![column as i64]);
    }
    let mut encoded_lines = Vec::new();
    source_index = 0;
    source_line = 0;
    source_column = 0;
    name_index = 0;
    for line in 0..generated_lines.len() {
        let mut column = 0i64;
        let mut encoded = Vec::new();
        let mut line_segments = segments.remove(&line).unwrap_or_default();
        line_segments.sort_by_key(|segment| segment[0]);
        for segment in line_segments {
            let mut values = vec![segment[0] - column];
            column = segment[0];
            if segment.len() >= 4 {
                values.extend([
                    segment[1] - source_index,
                    segment[2] - source_line,
                    segment[3] - source_column,
                ]);
                source_index = segment[1];
                source_line = segment[2];
                source_column = segment[3];
            }
            if segment.len() == 5 {
                values.push(segment[4] - name_index);
                name_index = segment[4];
            }
            encoded.push(encode_vlq(&values));
        }
        encoded_lines.push(encoded.join(","));
    }
    map["mappings"] = serde_json::Value::String(encoded_lines.join(";"));
    map["file"] =
        serde_json::Value::String(asset.strip_prefix("modules/").unwrap_or(asset).to_string());
    serde_json::to_string(&map).map_err(serialization_error)
}

fn remap_offset(offset: usize, edits: &[SourceEdit], prefixes: &[(usize, usize)]) -> Option<usize> {
    let index = edits.partition_point(|edit| edit.end <= offset);
    if edits.get(index).is_some_and(|edit| edit.start <= offset) {
        return None;
    }
    let (removed, added) = prefixes[index];
    offset.checked_sub(removed)?.checked_add(added)
}

fn line_offsets(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    let mut characters = source.char_indices().peekable();
    while let Some((offset, character)) = characters.next() {
        if character == '\r' && characters.peek().is_some_and(|(_, next)| *next == '\n') {
            let (offset, _) = characters.next().expect("CRLF lookahead");
            starts.push(offset + 1);
        } else if matches!(character, '\r' | '\n' | '\u{2028}' | '\u{2029}') {
            starts.push(offset + character.len_utf8());
        }
    }
    starts
}

fn line_column_offset(
    source: &str,
    lines: &[usize],
    line: usize,
    column: i64,
) -> BuildResult<usize> {
    let column = usize::try_from(column).map_err(|_| invalid_map())?;
    let offset = *lines.get(line).ok_or_else(invalid_map)?;
    let end = lines.get(line + 1).copied().unwrap_or(source.len());
    let text = source
        .get(offset..end)
        .ok_or_else(invalid_map)?
        .trim_end_matches(['\r', '\n', '\u{2028}', '\u{2029}']);
    let mut units = 0;
    for (byte, ch) in text.char_indices() {
        if units == column {
            return Ok(offset + byte);
        }
        units += ch.len_utf16();
    }
    if units == column {
        Ok(offset + text.len())
    } else {
        Err(invalid_map())
    }
}

fn offset_line_column(source: &str, lines: &[usize], offset: usize) -> BuildResult<(usize, usize)> {
    let line = lines
        .partition_point(|start| *start <= offset)
        .checked_sub(1)
        .ok_or_else(invalid_map)?;
    let prefix = source.get(lines[line]..offset).ok_or_else(invalid_map)?;
    Ok((line, prefix.encode_utf16().count()))
}

fn invalid_map() -> ReactClientBuildError {
    ReactClientBuildError::new(
        "FE-REACT-BUILD-MAP",
        "compiler emitted an invalid source-map segment",
    )
}

const BASE64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn decode_vlq(encoded: &str) -> BuildResult<Vec<i64>> {
    let mut values = Vec::new();
    let mut value = 0u64;
    let mut shift = 0u32;
    for byte in encoded.bytes() {
        let digit = BASE64
            .iter()
            .position(|candidate| *candidate == byte)
            .ok_or_else(invalid_map)? as u64;
        if shift > 55 {
            return Err(invalid_map());
        }
        value |= (digit & 31) << shift;
        if digit & 32 == 0 {
            let magnitude = i64::try_from(value >> 1).map_err(|_| invalid_map())?;
            values.push(if value & 1 == 0 {
                magnitude
            } else {
                -magnitude
            });
            value = 0;
            shift = 0;
        } else {
            shift += 5;
        }
    }
    if shift != 0 {
        return Err(invalid_map());
    }
    Ok(values)
}

fn encode_vlq(values: &[i64]) -> String {
    let mut output = String::new();
    for value in values {
        let mut value = (value.unsigned_abs() << 1) | u64::from(*value < 0);
        loop {
            let digit = (value & 31) as usize;
            value >>= 5;
            output.push(BASE64[digit | if value == 0 { 0 } else { 32 }] as char);
            if value == 0 {
                break;
            }
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, ReactClientBuildConfig) {
        let directory = tempfile::tempdir().expect("temporary project");
        for (name, source) in files {
            let path = directory.path().join(name);
            fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
            fs::write(path, source).expect("fixture source");
        }
        let config = ReactClientBuildConfig {
            project_root: directory.path().to_path_buf(),
            entry: directory.path().join(files[0].0),
            ..ReactClientBuildConfig::default()
        };
        (directory, config)
    }

    #[test]
    fn client_build_closes_jsx_tsx_graph_and_keeps_explicit_runtime_provider() {
        let (_directory, mut config) = fixture(&[
            (
                "app.jsx",
                "import { Card } from './components/card.tsx'; export const app = <Card value={3}/>;",
            ),
            (
                "components/card.tsx",
                "export function Card(props: { value: number }) { return <span>{props.value}</span>; }",
            ),
        ]);
        config.compile.generate_source_maps = true;
        config.externals.insert(
            "react/jsx-runtime".into(),
            "https://example.invalid/react-jsx.mjs".into(),
        );
        let build = build_react_client(&config).expect("closed client graph");
        assert_eq!(build.modules.len(), 2);
        assert_eq!(build.entry_asset, asset_path("app.jsx"));
        let entry = &build.modules[0];
        assert!(entry.code.contains("react/jsx-runtime"));
        assert!(!entry.code.contains("https://example.invalid"));
        assert!(
            entry
                .code
                .contains(&asset_path("components/card.tsx")["modules/".len()..])
        );
        assert!(!entry.code.contains("<Card"));
        for module in &build.modules {
            assert_eq!(
                module.output_hash,
                ContentHash::compute(module.code.as_bytes())
            );
            assert!(module.source_map.is_some());
            assert!(module.code.contains("//# sourceMappingURL="));
            CanonicalEs2020Parser
                .parse(module.code.as_str(), crate::ast::ParseGoal::Module)
                .expect("emitted module parses natively");
        }
    }

    #[test]
    fn client_build_closes_lazy_tsx_graph_without_eager_imports() {
        let files = [
            (
                "app.tsx",
                "import { lazy } from 'react'; export const View = lazy(() => import('./views/card')); export const load = () => import('./views/card');",
            ),
            (
                "views/card.tsx",
                "import { value } from '../value.js'; export default function Card() { return <span>{value}</span>; } export const parent = () => import('../app.tsx');",
            ),
            ("value.js", "export const value = 7;"),
        ];
        let (_directory, mut config) = fixture(&files);
        config.externals = BTreeMap::from([
            ("react".into(), "https://example.invalid/react.mjs".into()),
            (
                "react/jsx-runtime".into(),
                "https://example.invalid/jsx.mjs".into(),
            ),
        ]);
        config.compile.generate_source_maps = true;
        let build = build_react_client(&config).expect("lazy TSX graph");
        assert_eq!(
            build.modules.len(),
            3,
            "duplicate edges do not duplicate modules"
        );
        let entry = &build.modules[0];
        let lazy_name = asset_path("views/card.tsx");
        let lazy_call = format!(
            "import(\"./{}\")",
            lazy_name.strip_prefix("modules/").unwrap()
        );
        assert_eq!(entry.code.matches(&lazy_call).count(), 2);
        assert!(
            !entry.code.contains("from \"./"),
            "lazy edge stays an ImportCall"
        );
        assert_eq!(
            entry
                .dependencies
                .iter()
                .filter(|dep| dep.target == lazy_name)
                .count(),
            2
        );
        let card = build
            .modules
            .iter()
            .find(|module| module.source_path == "views/card.tsx")
            .unwrap();
        assert!(
            card.dependencies
                .iter()
                .any(|dep| dep.target == build.entry_asset)
        );
        assert!(card.code.contains("react/jsx-runtime"));
        build.verify_integrity().unwrap();
        assert_eq!(build, build_react_client(&config).unwrap());

        let (_other, mut relocated) = fixture(&files);
        relocated.externals = config.externals.clone();
        relocated.compile = config.compile.clone();
        assert_eq!(build, build_react_client(&relocated).unwrap());
        fs::write(
            config.project_root.join("value.js"),
            "export const value = 8;",
        )
        .unwrap();
        assert_ne!(
            build.graph_hash,
            build_react_client(&config).unwrap().graph_hash
        );
    }

    #[test]
    fn client_build_dynamic_imports_preserve_literals_comments_and_templates() {
        let source = r#"const text = "import('./fake.js')"; const regex = /import\('\.\/fake.js'\)/;
const object = { import(path) { return path; } };
object.import('./fake.js');
const escaped = a\u{62}import('./fake.js');
export const meta = import.meta;
export const load = () => import /* keep */ (
    (('./l\u0061zy.js'))
);
export const describe = async () => `loaded:${(await import('./lazy.js')).value}`;
"#;
        let (_directory, mut config) =
            fixture(&[("app.js", source), ("lazy.js", "export const value = 1;")]);
        config.compile.generate_source_maps = true;
        let build = build_react_client(&config).expect("exact lexical import rewriting");
        let entry = &build.modules[0];
        assert_eq!(entry.dependencies.len(), 2);
        assert!(entry.code.contains("import /* keep */ (\n    ((\"./"));
        assert!(entry.code.contains("object.import('./fake.js')"));
        assert!(entry.code.contains(r"a\u{62}import('./fake.js')"));
        assert!(entry.code.contains("import.meta"));
        assert!(entry.code.contains("`loaded:${(await import("));
        let map: serde_json::Value =
            serde_json::from_str(entry.source_map.as_ref().unwrap()).unwrap();
        assert_eq!(map["sourcesContent"][0], source);
    }

    #[test]
    fn client_build_dynamic_imports_enforce_missing_ambiguous_and_root_bounds() {
        let (directory, config) = fixture(&[
            (
                "app.js",
                "export const load = () => import('./missing.js');",
            ),
            ("both.js", "export const value = 1;"),
            ("both.ts", "export const value: number = 2;"),
        ]);
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-MISSING"
        );
        fs::write(&config.entry, "export const load = () => import('./both');").unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-AMBIGUOUS"
        );
        fs::write(
            &config.entry,
            "if (false) { import('./missing.js'); } export {};",
        )
        .unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-MISSING"
        );

        let nested = directory.path().join("project");
        fs::create_dir(&nested).unwrap();
        let mut confined = config.clone();
        confined.project_root = nested.clone();
        confined.entry = nested.join("app.js");
        fs::write(
            &confined.entry,
            "export const load = () => import('../both.js');",
        )
        .unwrap();
        assert_eq!(
            build_react_client(&confined).unwrap_err().code,
            "FE-REACT-BUILD-ROOT"
        );
    }

    #[test]
    fn client_build_dynamic_imports_share_all_graph_budgets_and_external_policy() {
        let app = "export const load = () => import('./lazy.js');";
        let lazy = "export const value = 1;";
        let (_directory, mut config) = fixture(&[("app.js", app), ("lazy.js", lazy)]);
        let baseline = build_react_client(&config).unwrap();
        config.max_modules = 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config.max_modules = 2;
        config.max_source_bytes = app.len() + lazy.len();
        build_react_client(&config).expect("exact source budget");
        config.max_source_bytes -= 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config.max_source_bytes += 1;
        config.max_output_bytes = baseline
            .modules
            .iter()
            .map(|module| module.code.len())
            .sum();
        build_react_client(&config).expect("exact output budget");
        config.max_output_bytes -= 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config.max_output_bytes = 4096;
        config.max_source_bytes = 4096;
        fs::write(
            &config.entry,
            "export const load = () => import('optional-ui');",
        )
        .unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-EXTERNAL"
        );
        config.externals.insert(
            "optional-ui".into(),
            "https://example.invalid/ui.mjs".into(),
        );
        let build = build_react_client(&config).unwrap();
        assert_eq!(build.modules.len(), 1);
        assert!(build.modules[0].code.contains("import(\"optional-ui\")"));
        assert!(build.modules[0].dependencies[0].external);
        build.verify_integrity().unwrap();
    }

    #[test]
    fn dynamic_import_literal_edits_preserve_line_continuations_and_utf16_maps() {
        let original =
            "const emoji = '😀'; const load = () => import('./la\\\nzy.js'); const value = 1;";
        let tree = CanonicalEs2020Parser
            .parse(original, crate::ast::ParseGoal::Module)
            .unwrap();
        let mut ast = serde_json::to_value(tree).unwrap();
        let imports = bounded_dynamic_imports(original, &ast, "app.js").unwrap();
        assert_eq!(imports.len(), 1);
        let mut replacement = js_string("./hashed.mjs").unwrap();
        replacement.insert_str(replacement.len() - 1, "\\\n");
        let edits = [SourceEdit {
            start: imports[0].span.start,
            end: imports[0].span.end,
            replacement,
        }];
        let targets = BTreeMap::from([("./lazy.js".into(), "./hashed.mjs".into())]);
        verify_dynamic_import_edits(original, &mut ast, &edits, &targets).unwrap();
        let generated = apply_edits(original, &edits).unwrap();
        assert_eq!(line_offsets(original).len(), line_offsets(&generated).len());
        let value_offset = original.find("const value").unwrap();
        let (_, value_column) =
            offset_line_column(original, &line_offsets(original), value_offset).unwrap();
        let map = serde_json::json!({
            "version": 3, "sources": ["app.js"], "sourcesContent": [original], "names": [],
            "mappings": format!(
                "{};{}",
                encode_vlq(&[0, 0, 0, 0]),
                encode_vlq(&[value_column as i64, 0, 1, value_column as i64]),
            ),
        })
        .to_string();
        let mapped: serde_json::Value = serde_json::from_str(
            &remap_source_map(&map, original, &generated, &edits, "modules/app.mjs").unwrap(),
        )
        .unwrap();
        let segment = decode_vlq(
            mapped["mappings"]
                .as_str()
                .unwrap()
                .split(';')
                .nth(1)
                .unwrap(),
        )
        .unwrap();
        let (_, new_column) = offset_line_column(
            &generated,
            &line_offsets(&generated),
            generated.find("const value").unwrap(),
        )
        .unwrap();
        assert_eq!(segment, vec![new_column as i64, 0, 1, value_column as i64]);
        assert_eq!(mapped["sourcesContent"][0], original);
    }

    #[test]
    fn dynamic_import_edit_verifier_rejects_changes_to_another_expression() {
        let source = "const text = './lazy.js'; export const load = () => import('./lazy.js');";
        let tree = CanonicalEs2020Parser
            .parse(source, crate::ast::ParseGoal::Module)
            .unwrap();
        let mut expected = serde_json::to_value(tree).unwrap();
        let start = source.find("'./lazy.js'").unwrap();
        let edits = [SourceEdit {
            start,
            end: start + "'./lazy.js'".len(),
            replacement: "\"./other.mjs\"".into(),
        }];
        let targets = BTreeMap::from([("./lazy.js".into(), "./other.mjs".into())]);
        assert_eq!(
            verify_dynamic_import_edits(source, &mut expected, &edits, &targets)
                .unwrap_err()
                .code,
            "FE-REACT-BUILD-SPAN"
        );
    }

    #[test]
    fn client_build_preserves_esm_cycles_and_reexports() {
        let (_directory, config) = fixture(&[
            (
                "app.js",
                "import { next } from './cycle.js'; export let value = 1; export function step() { value += 1; return next(); }",
            ),
            (
                "cycle.js",
                "import { value } from './app.js'; export function next() { return value; } export { value as current } from './app.js';",
            ),
        ]);
        let build = build_react_client(&config).expect("cyclic ESM build");
        assert_eq!(build.modules.len(), 2);
        assert_eq!(build.modules[1].dependencies.len(), 2);
        assert!(build.modules[0].code.contains("export let value = 1"));
        assert!(
            build.modules[1]
                .code
                .contains("export { value as current } from")
        );
        assert_eq!(build.modules[1].dependencies[0].target, build.entry_asset);
    }

    #[test]
    fn client_build_emits_shared_default_only_json_modules_and_maps() {
        let source = r#"{"__proto__":{"safe":true},"x":1,"x":2,"neg":-0,"large":1e400,"lone":"\ud800","\udfff":"\u2028\u2029","quote\"key":"a:b"}"#;
        let (directory, mut config) = fixture(&[
            (
                "app.js",
                "import data, { default as same } from './data.json' with { type: 'json' }; import * as ns from './data.json' with { type: 'json' }; export { default as config } from './data.json' with { type: 'json' }; export * as values from './data.json' with { type: 'json' }; export const shared = data === same && data === ns.default;",
            ),
            ("data.json", source),
        ]);
        config.compile.generate_source_maps = true;
        let build = build_react_client(&config).unwrap();
        assert_eq!(build.modules.len(), 2);
        assert_eq!(build.modules[0].dependencies.len(), 4);
        assert!(
            build.modules[0]
                .dependencies
                .iter()
                .all(|edge| { edge.target == build.modules[1].asset_path && !edge.external })
        );
        assert!(!build.modules[0].code.contains("with {"));
        let json = &build.modules[1];
        assert_eq!(json.source_hash, ContentHash::compute(source.as_bytes()));
        assert!(json.code.contains(r#"["__proto__"]"#));
        assert!(json.code.contains(r#"["\udfff"]"#));
        assert!(json.code.contains(r#""\ud800""#));
        assert!(json.code.contains("-0"));
        assert!(json.code.contains("1e400"));
        assert!(!json.code.contains("JSON.parse"));
        assert!(json.dependencies.is_empty());
        let map: serde_json::Value =
            serde_json::from_str(json.source_map.as_ref().unwrap()).unwrap();
        assert_eq!(map["sourcesContent"][0], source);
        assert_eq!(map["sources"][0], "data.json");
        assert_eq!(build, build_react_client(&config).unwrap());
        build.verify_integrity().unwrap();

        fs::write(directory.path().join("data.json"), r#"{"x":3}"#).unwrap();
        let changed = build_react_client(&config).unwrap();
        assert_ne!(build.graph_hash, changed.graph_hash);
        assert_ne!(json.output_hash, changed.modules[1].output_hash);
        assert_eq!(json.asset_path, changed.modules[1].asset_path);
    }

    #[test]
    fn client_build_checks_json_attributes_and_default_only_exports_on_every_edge() {
        let (_directory, mut config) = fixture(&[
            (
                "app.js",
                "import data from './data.json' with { type: 'json' };",
            ),
            ("data.json", "{}"),
            ("code.js", "export default {};"),
        ]);
        for (source, code) in [
            ("import './data.json';", "FE-REACT-BUILD-ATTRIBUTES"),
            (
                "import './data.json' with { type: 'css' };",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "import './data.json' with { type: 'json', integrity: 'unchecked' };",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "import './code.js' with { type: 'json' };",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "import { x } from './data.json' with { type: 'json' };",
                "FE-REACT-BUILD-EXPORT",
            ),
            (
                "import data, { x as other } from './data.json' with { type: 'json' };",
                "FE-REACT-BUILD-EXPORT",
            ),
            (
                "export { x as default } from './data.json' with { type: 'json' };",
                "FE-REACT-BUILD-EXPORT",
            ),
            (
                "export { 'not,default' as x } from './data.json' with { type: 'json' };",
                "FE-REACT-BUILD-EXPORT",
            ),
            (
                "import './data.json' with { type: 'json' }; import './data.json';",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "export const load = () => import('./data.json');",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "export const load = () => import('./data.json', { with: { type: 'json' } });",
                "FE-REACT-BUILD-DYNAMIC",
            ),
        ] {
            fs::write(&config.entry, source).unwrap();
            assert_eq!(
                build_react_client(&config).unwrap_err().code,
                code,
                "{source}"
            );
        }
        fs::write(
            &config.entry,
            "import './data.json' with { type: 'json', type: 'json' };",
        )
        .unwrap();
        assert!(
            build_react_client(&config).is_err(),
            "duplicate attributes must fail parsing"
        );
        for source in [
            "import './data.json' with { type: 'json' };",
            "import * as data from './data.json' with { type: 'json' };",
            "import { 'default' as data } from './data.json' with { type: 'json' };",
            "export { 'default' as 'a,b' } from './data.json' with { type: 'json' };",
            "export * from './data.json' with { type: 'json' };",
        ] {
            fs::write(&config.entry, source).unwrap();
            build_react_client(&config).unwrap_or_else(|error| panic!("{source}: {error}"));
        }
        config.externals.insert(
            "typed-provider".into(),
            "https://example.invalid/data.json".into(),
        );
        fs::write(
            &config.entry,
            "import data from 'typed-provider' with { type: 'json' };",
        )
        .unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-ATTRIBUTES"
        );
    }

    #[test]
    fn client_build_json_validation_rejects_javascript_and_keeps_primitive_spellings() {
        let (directory, config) = fixture(&[
            (
                "app.js",
                "import data from './data.json' with { type: 'json' }; export default data;",
            ),
            ("data.json", "null"),
        ]);
        for source in [
            "",
            "undefined",
            "NaN",
            "[1,]",
            "{\"x\":1,}",
            "{x:1}",
            "01",
            "true false",
            "/* comment */0",
            r#""\x41""#,
            r#""unterminated"#,
        ] {
            fs::write(directory.path().join("data.json"), source).unwrap();
            assert_eq!(
                build_react_client(&config).unwrap_err().code,
                "FE-REACT-BUILD-JSON",
                "{source}"
            );
        }
        for source in [
            "null",
            "false",
            "true",
            "-0",
            "1e400",
            "9007199254740993",
            r#""\ud800""#,
            "\"\u{2028}\u{2029}\"",
            "[]",
            "{}",
        ] {
            fs::write(directory.path().join("data.json"), source).unwrap();
            let build =
                build_react_client(&config).unwrap_or_else(|error| panic!("{source}: {error}"));
            assert!(build.modules[1].code.contains(source), "{source}");
        }

        let mut config = config;
        config.compile.generate_source_maps = true;
        for source in ["0\r", "0\r\n", "0\n"] {
            fs::write(directory.path().join("data.json"), source).unwrap();
            let build = build_react_client(&config).unwrap();
            let map: serde_json::Value =
                serde_json::from_str(build.modules[1].source_map.as_ref().unwrap()).unwrap();
            let mapped_lines: Vec<_> = map["mappings"]
                .as_str()
                .unwrap()
                .split(';')
                .enumerate()
                .filter_map(|(line, mapping)| (!mapping.is_empty()).then_some(line))
                .collect();
            assert_eq!(
                mapped_lines,
                vec![1],
                "generated wrappers must stay unmapped: {source:?}"
            );
            assert_eq!(map["sourcesContent"][0], source);
        }
    }

    #[test]
    fn client_build_json_assets_obey_existing_graph_and_byte_limits() {
        let entry = "import data from './data.json' with { type: 'json' }; export default data;";
        let data = r#"{"nested":[1,2,3],"__proto__":true}"#;
        let (_directory, mut config) = fixture(&[("app.js", entry), ("data.json", data)]);
        config.compile.generate_source_maps = true;
        config.max_modules = 2;
        config.max_source_bytes = entry.len() + data.len();
        let build = build_react_client(&config).unwrap();
        config.max_output_bytes = build
            .modules
            .iter()
            .map(|module| module.code.len() + module.source_map.as_ref().map_or(0, String::len))
            .sum();
        build_react_client(&config).expect("exact delivered byte budget");
        let exact = config.clone();
        config.max_output_bytes -= 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config = exact.clone();
        config.max_source_bytes -= 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config = exact;
        config.max_modules = 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
    }

    #[test]
    fn client_build_refuses_missing_ambiguous_and_escaping_modules() {
        let (directory, mut config) = fixture(&[
            ("app.js", "import './missing.js';"),
            ("both.js", "export const value = 1;"),
            ("both.ts", "export const value: number = 2;"),
        ]);
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-MISSING"
        );
        fs::write(&config.entry, "import './both';").unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-AMBIGUOUS"
        );
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("outside.js"), "export const value = 1;").unwrap();
        config.entry = outside.path().join("outside.js");
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-ROOT"
        );
        assert_eq!(
            directory.path().read_dir().unwrap().count(),
            3,
            "builder must not publish partial assets"
        );
    }

    #[cfg(unix)]
    #[test]
    fn client_build_refuses_symlink_escape() {
        let (directory, config) = fixture(&[("app.js", "import './linked.js';")]);
        let outside = tempfile::tempdir().unwrap();
        let outside_source = outside.path().join("secret.js");
        fs::write(&outside_source, "throw new Error('must not be captured');").unwrap();
        std::os::unix::fs::symlink(outside_source, directory.path().join("linked.js")).unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-ROOT"
        );
    }

    #[test]
    fn client_build_refuses_unconfigured_external_and_dynamic_loading() {
        let (_directory, config) = fixture(&[("app.jsx", "export const app = <div/>;")]);
        let error = build_react_client(&config).unwrap_err();
        assert_eq!(error.code, "FE-REACT-BUILD-EXTERNAL");
        assert!(error.message.contains("--external react/jsx-runtime="));
        for source in [
            "const path = './later.js'; const load = () => import(path);",
            "const load = () => import('./' + 'later.js');",
            "const load = () => import('./later.js', {});",
            "const data = require('./data.js');",
            "module.exports = 1;",
        ] {
            fs::write(&config.entry, source).unwrap();
            assert_eq!(
                build_react_client(&config).unwrap_err().code,
                "FE-REACT-BUILD-DYNAMIC",
                "{source}"
            );
        }
    }

    #[test]
    fn client_build_source_module_and_output_budgets_are_enforced() {
        let source = "export const value = 42;";
        let (_directory, mut config) =
            fixture(&[("app.js", source), ("dep.js", "export const dep = 1;")]);
        config.max_source_bytes = source.len();
        let build = build_react_client(&config).expect("exact source budget");
        config.max_source_bytes -= 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config.max_source_bytes = 1_024;
        config.max_output_bytes = build.modules[0].code.len() - 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config.max_output_bytes = 1_024;
        config.max_modules = 1;
        fs::write(&config.entry, "import './dep.js';").unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
    }

    #[test]
    fn client_build_is_relocatable_and_hash_binds_all_inputs() {
        let files = [
            (
                "app.js",
                "import { value } from './value'; export { value };",
            ),
            ("value.ts", "export const value: number = 7;"),
        ];
        let (_first, first) = fixture(&files);
        let (_second, mut second) = fixture(&files);
        let original = build_react_client(&first).unwrap();
        assert_eq!(original, build_react_client(&second).unwrap());
        second.externals.insert(
            "unused-provider".into(),
            "https://example.invalid/provider.mjs".into(),
        );
        assert_ne!(
            original.graph_hash,
            build_react_client(&second).unwrap().graph_hash
        );
        second.externals.clear();
        fs::write(
            second.project_root.join("value.ts"),
            "export const value: number = 8;",
        )
        .unwrap();
        assert_ne!(
            original.graph_hash,
            build_react_client(&second).unwrap().graph_hash
        );
    }

    #[test]
    fn client_build_external_providers_are_explicit_and_credential_free() {
        for url in [
            "javascript:alert(1)",
            "file:///tmp/react.mjs",
            "http://example.com/react.mjs",
            "https://user:password@example.com/react.mjs",
        ] {
            let externals = BTreeMap::from([("react".into(), url.into())]);
            assert_eq!(
                validate_externals(&externals).unwrap_err().code,
                "FE-REACT-BUILD-EXTERNAL",
                "{url}"
            );
        }
        for url in [
            "https://example.com/react.mjs",
            "http://localhost:8080/react.mjs",
            "http://127.0.0.1/react.mjs",
            "http://[::1]/react.mjs",
        ] {
            validate_externals(&BTreeMap::from([("react".into(), url.into())]))
                .expect("explicit allowed provider");
        }
    }

    #[test]
    fn client_build_external_keys_are_exact_bare_specifiers() {
        for specifier in [
            "react/",
            "@scope/package/",
            "https://example.com/react.mjs",
            "node:fs",
            "data:text/javascript,export default 1",
        ] {
            let externals =
                BTreeMap::from([(specifier.into(), "https://example.com/provider.mjs".into())]);
            assert_eq!(
                validate_externals(&externals).unwrap_err().code,
                "FE-REACT-BUILD-EXTERNAL",
                "{specifier}",
            );
        }
        for specifier in ["react", "react/jsx-runtime", "@scope/package/subpath"] {
            validate_externals(&BTreeMap::from([(
                specifier.into(),
                "https://example.com/provider.mjs".into(),
            )]))
            .expect("exact bare provider specifier");
        }
    }

    #[test]
    fn client_build_loader_words_in_property_names_are_ordinary_javascript() {
        let source = "const options = { module: 1, exports: 2, require: 3, import: 4 }; export const value = options.module + options.exports + options.require + options.import; export const text = 'ImportMeta require module exports';";
        let (_directory, config) = fixture(&[("app.js", source)]);
        let build = build_react_client(&config).expect("property names are not loader bindings");
        assert!(build.modules[0].code.contains("options.require"));
    }

    #[test]
    fn client_build_source_maps_handle_every_ecmascript_line_terminator() {
        for separator in ["\n", "\r", "\r\n", "\u{2028}", "\u{2029}"] {
            let source =
                format!("import './dep.js';{separator}export const value = '😀';{separator}");
            let (_directory, mut config) =
                fixture(&[("app.js", &source), ("dep.js", "export const dep = 1;")]);
            config.compile.generate_source_maps = true;
            let build = build_react_client(&config)
                .unwrap_or_else(|error| panic!("{separator:?}: {error}"));
            let map: serde_json::Value =
                serde_json::from_str(build.modules[0].source_map.as_ref().unwrap()).unwrap();
            assert_eq!(map["sourcesContent"][0], source);
            assert!(
                map["mappings"]
                    .as_str()
                    .unwrap()
                    .split(';')
                    .nth(1)
                    .is_some_and(|line| !line.is_empty())
            );
        }
    }

    #[test]
    fn client_build_verifier_rejects_code_map_provider_and_link_tampering() {
        let (_directory, mut config) = fixture(&[
            ("app.js", "import './dep.js'; export const value = 1;"),
            ("dep.js", "export const dep = 1;"),
        ]);
        config.compile.generate_source_maps = true;
        let build = build_react_client(&config).unwrap();
        build.verify_integrity().unwrap();
        let mut tampered = build.clone();
        tampered.modules[0]
            .code
            .push_str("\nconsole.log('altered');");
        tampered.modules[0].output_hash = ContentHash::compute(tampered.modules[0].code.as_bytes());
        assert!(
            tampered.verify_integrity().is_err(),
            "even rehashed code changes the graph identity"
        );
        let mut tampered = build.clone();
        tampered.modules[0].source_map.as_mut().unwrap().push(' ');
        assert!(
            tampered.verify_integrity().is_err(),
            "source-map bytes are committed"
        );
        let mut tampered = build.clone();
        tampered
            .import_map
            .insert("react".into(), "https://example.invalid/other.mjs".into());
        assert!(
            tampered.verify_integrity().is_err(),
            "provider selection is committed"
        );
        let mut tampered = build.clone();
        tampered.config_hash = ContentHash::compute(b"different compiler options");
        assert!(
            tampered.verify_integrity().is_err(),
            "compiler settings are committed"
        );
        let mut tampered = build.clone();
        tampered.modules[0].dependencies[0].target = "modules/missing.mjs".into();
        tampered.graph_hash = graph_identity_hash(
            &tampered.entry_asset,
            tampered.config_hash,
            &tampered.import_map,
            &tampered.modules,
        )
        .unwrap();
        assert!(
            tampered.verify_integrity().is_err(),
            "a correctly hashed dangling edge is still invalid"
        );
    }

    #[test]
    fn import_rewrite_remaps_source_columns_without_changing_original_positions() {
        let original = "import './dep.js'; const \u{03b2} = 1;\nexport { \u{03b2} };\n";
        let declaration_end = original.find(';').unwrap() + 1;
        let binding_column = original.find("const").unwrap() as i64;
        let map = serde_json::json!({
            "version": 3, "sources": ["app.js"], "sourcesContent": [original], "names": [],
            "mappings": format!("{},{};{}", encode_vlq(&[0,0,0,0]), encode_vlq(&[binding_column,0,0,binding_column]), encode_vlq(&[0,0,1,-binding_column])),
        }).to_string();
        let edits = [SourceEdit {
            start: 0,
            end: declaration_end,
            replacement: "import './much-longer-module-name.mjs';".into(),
        }];
        let generated = apply_edits(original, &edits).unwrap();
        let result: serde_json::Value = serde_json::from_str(
            &remap_source_map(&map, original, &generated, &edits, "modules/app.mjs").unwrap(),
        )
        .unwrap();
        let mappings = result["mappings"].as_str().unwrap();
        let first_line = mappings.split(';').next().unwrap();
        let mut segments = first_line
            .split(',')
            .map(|segment| decode_vlq(segment).unwrap());
        assert_eq!(segments.next().unwrap(), vec![0]);
        let first = segments.next().unwrap();
        assert_eq!(
            first,
            vec![
                generated.find("const").unwrap() as i64,
                0,
                0,
                binding_column
            ]
        );
        assert_eq!(result["sourcesContent"][0], original);
        assert_eq!(result["file"], "app.mjs");
    }

    #[test]
    fn import_rewrite_terminates_preceding_same_line_source_mapping() {
        let original = "\"use client\"; import './dep.js'; const value = 1;";
        let start = original.find("import").unwrap();
        let end = original[start..].find(';').unwrap() + start + 1;
        let binding = original.find("const").unwrap() as i64;
        let map = serde_json::json!({
            "version": 3, "sources": ["app.js"], "sourcesContent": [original], "names": [],
            "mappings": ([
                encode_vlq(&[0, 0, 0, 0]),
                encode_vlq(&[start as i64, 0, 0, start as i64]),
                encode_vlq(&[binding - start as i64, 0, 0, binding - start as i64]),
            ].join(",")),
        })
        .to_string();
        let edits = [SourceEdit {
            start,
            end,
            replacement: "import './much-longer-module-name.mjs';".into(),
        }];
        let generated = apply_edits(original, &edits).unwrap();
        let result: serde_json::Value = serde_json::from_str(
            &remap_source_map(&map, original, &generated, &edits, "modules/app.mjs").unwrap(),
        )
        .unwrap();
        let segments: Vec<_> = result["mappings"]
            .as_str()
            .unwrap()
            .split(',')
            .map(|segment| decode_vlq(segment).unwrap())
            .collect();
        assert_eq!(segments[0], vec![0, 0, 0, 0]);
        assert_eq!(
            segments[1],
            vec![start as i64],
            "the rebuilt import must be explicitly unmapped"
        );
        assert_eq!(
            segments[2],
            vec![
                generated.find("const").unwrap() as i64 - start as i64,
                0,
                0,
                binding
            ]
        );
    }

    #[test]
    fn react_ssr_renders_multifile_jsx_tsx_json_graph_deterministically() {
        let (_dir, config) = fixture(&[
            (
                "entry.tsx",
                r#"
import { Header } from './header.jsx';
import meta from './meta.json' with { type: 'json' };
export default function App() {
  return (
    <main className="app-shell" data-env={meta.env}>
      <Header title={meta.title} count={2} />
      <p style={{ marginTop: 12, opacity: 0.5 }}>{'A < B & "C"'}</p>
      <input type="text" disabled={true} readOnly={true} />
    </main>
  );
}
"#,
            ),
            (
                "header.jsx",
                r#"
export function Header(props) {
  return (
    <>
      <h1>{props.title}</h1>
      <span data-count={props.count}>{props.count > 1 ? 'plural' : 'single'}</span>
    </>
  );
}
"#,
            ),
            ("meta.json", r#"{"env": "prod", "title": "Franken <SSR>"}"#),
        ]);
        let mut ssr_config = config;
        ssr_config.entry = ssr_config.project_root.join("entry.tsx");

        let first = build_react_ssr(&ssr_config).expect("multi-file SSR build should succeed");
        let second = build_react_ssr(&ssr_config).expect("repeat SSR build should succeed");
        assert_eq!(first, second, "SSR output and hashes must be deterministic");
        assert_eq!(first.schema_version, REACT_SSR_BUILD_SCHEMA_VERSION);
        assert_eq!(first.rendered_root_kind, "function_component");
        assert_eq!(first.modules.len(), 3);
        assert_eq!(first.rendered_element_count, 5);
        assert_eq!(
            first.rendered_html,
            "<main class=\"app-shell\" data-env=\"prod\"><h1>Franken &lt;SSR&gt;</h1><span data-count=\"2\">plural</span><p style=\"margin-top:12px;opacity:0.5\">A &lt; B &amp; &quot;C&quot;</p><input type=\"text\" disabled=\"\" readonly=\"\"/></main>"
        );
        first
            .verify_integrity()
            .expect("SSR build integrity must verify");
    }

    #[test]
    fn react_ssr_supports_classic_runtime_and_default_element_export() {
        let (_dir, mut config) = fixture(&[
            (
                "entry.jsx",
                "import { label } from './label.js';\nexport default <section className=\"hero\">{label}</section>;\n",
            ),
            ("label.js", "export const label = 'Classic SSR';\n"),
        ]);
        config.compile.lowering_config.runtime_mode =
            crate::jsx_tsx_parser::JsxRuntimeMode::Classic;
        let built = build_react_ssr(&config).expect("classic SSR should succeed");
        assert_eq!(built.rendered_root_kind, "element");
        assert_eq!(
            built.rendered_html,
            "<section class=\"hero\">Classic SSR</section>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_fails_closed_on_remote_non_react_external_and_runtime_throw() {
        let (_dir, mut config) = fixture(&[(
            "entry.jsx",
            "import pkg from 'remote-pkg';\nexport default <div>{pkg}</div>;\n",
        )]);
        config.externals.insert(
            "remote-pkg".to_string(),
            "https://example.test/remote-pkg.mjs".to_string(),
        );
        let err = build_react_ssr(&config).expect_err("offline SSR must reject remote externals");
        assert_eq!(err.code, "FE-REACT-SSR-EXTERNAL");

        let (_dir2, throw_config) = fixture(&[(
            "entry.jsx",
            "export default function Boom() { throw new Error('ssr-boom'); }\n",
        )]);
        let err = build_react_ssr(&throw_config).expect_err("SSR throw must fail closed");
        assert_eq!(err.code, "FE-REACT-SSR-EXECUTION");

        let (_dir3, missing_export) = fixture(&[("entry.jsx", "export const helper = 42;\n")]);
        let err = build_react_ssr(&missing_export).expect_err("missing SSR root must fail closed");
        assert_eq!(err.code, "FE-REACT-SSR-EXECUTION");
    }

    #[test]
    fn react_hydration_couples_verified_client_and_ssr_graphs_and_detects_tamper() {
        let (_dir, mut config) = fixture(&[
            (
                "entry.jsx",
                "import { msg } from './msg.js';\nexport default function Page() { return <article data-kind=\"hydrated\">{msg}</article>; }\n",
            ),
            ("msg.js", "export const msg = 'Hydrate </script> safely';\n"),
        ]);
        config.externals.insert(
            "react/jsx-runtime".to_string(),
            "https://example.test/react-jsx-runtime.mjs".to_string(),
        );
        config.externals.insert(
            "react-dom/client".to_string(),
            "https://example.test/react-dom-client.mjs".to_string(),
        );

        let hydration = build_react_hydration(&config).expect("hydration build should succeed");
        assert_eq!(
            hydration.schema_version,
            REACT_HYDRATION_BUILD_SCHEMA_VERSION
        );
        assert_eq!(hydration.client.modules.len(), 2);
        assert_eq!(hydration.ssr.modules.len(), 2);
        assert_eq!(
            hydration.ssr.rendered_html,
            "<article data-kind=\"hydrated\">Hydrate &lt;/script&gt; safely</article>"
        );
        assert!(hydration.index_html.contains(&format!(
            "<div id=\"root\" data-franken-hydration-hash=\"{}\">{}</div>",
            hydration.hydration_hash.to_hex(),
            hydration.ssr.rendered_html
        )));
        assert!(hydration.index_html.contains("__FRANKEN_HYDRATION_DATA__"));
        assert!(hydration.bootstrap_code.contains("hydrateRoot"));
        hydration.verify_integrity().unwrap();

        let mut tampered = hydration.clone();
        tampered.ssr.rendered_html.push_str("<!-- tampered -->");
        assert!(tampered.verify_integrity().is_err());

        let mut tampered_html = hydration;
        tampered_html.index_html = tampered_html
            .index_html
            .replace("data-franken-hydration-hash", "data-wrong-hash");
        assert!(tampered_html.verify_integrity().is_err());
    }
}
