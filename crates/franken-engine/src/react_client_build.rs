//! Closed-world ESM client builds using the native React compiler.
//!
//! Source capture is bounded by an explicit project root and resource limits.
//! Modules remain ESM, so the browser owns live bindings, cycles, top-level
//! await, and evaluation order. No guest code or external provider is executed
//! while building. Literal dynamic imports retain lazy ESM execution and share
//! the bounded graph with static imports. Local JSON dependencies with the
//! explicit `type: "json"` attribute become default-only ESM assets. Installed
//! ESM packages use browser/import exports conditions and bounded package
//! metadata; legacy packages may select their explicit ESM module entry.
//! Strict CommonJS providers are captured as inert factories with separate ESM
//! facades. Literal require calls preserve lazy evaluation, cycles and shared
//! exports; computed/ambient require and synchronous require of ESM are refused.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::ast::{ExportKind, Expression, ImportClause, ParseGoal, Statement};
use crate::baseline_interpreter::{
    BrowserModuleFormat, MAX_PACKAGE_MANIFEST_BYTES, ModuleResolutionFailureReason,
    PackageManifest, resolve_browser_package, resolve_browser_require_file,
};
use crate::capability::RuntimeCapability;
use crate::evidence_ledger::RuntimeEvidenceAuthority;
use crate::execution_orchestrator::{ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig};
use crate::hash_tiers::ContentHash;
use crate::import_attributes::ImportAttributes;
use crate::jsx_tsx_parser::import_call_candidates;
use crate::lowering_pipeline::{AmbientAuthorityGrant, TypedHostcallAnnotation};
use crate::module_resolver::{
    CapabilityPolicyHook, DeterministicModuleResolver, ExecutionModuleResolver, ImportStyle,
    ModuleDefinition, ModuleDependency, ModuleRequest, ModuleResolver, ModuleSyntax,
    ResolutionContext, validate_import_attributes,
};
use crate::parser::{CanonicalEs2020Parser, Es2020Parser};
use crate::react_commonjs::{
    CommonJsAnalysis, analyze_commonjs, emit_commonjs_facade, emit_commonjs_factory,
};
use crate::react_compilation_pipeline::{
    ReactCompileConfig, ReactInputLanguage, compile_react_module,
};
use crate::runtime_config::RuntimeConfig;

pub const REACT_CLIENT_BUILD_SCHEMA_VERSION: &str = "franken-engine.react-client-build.v1";
pub const REACT_SSR_BUILD_SCHEMA_VERSION: &str = "franken-engine.react-ssr-build.v1";
pub const REACT_HYDRATION_BUILD_SCHEMA_VERSION: &str = "franken-engine.react-hydration-build.v1";
const EXTENSIONS: &[&str] = &["js", "mjs", "cjs", "jsx", "ts", "mts", "tsx"];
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
    /// Exact capability annotations for native execution of these emitted
    /// bytes. The graph hash commits their presence and complete contents.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typed_hostcall_annotations: Option<Vec<TypedHostcallAnnotation>>,
    pub source_map: Option<String>,
    pub source_hash: ContentHash,
    pub output_hash: ContentHash,
    pub dependencies: Vec<ReactClientDependency>,
}

/// Captured package metadata participates in executable graph selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactClientPackageInput {
    pub source_path: String,
    pub source_hash: ContentHash,
}

/// An inert CommonJS factory. Its source is also represented by a public ESM
/// facade in `modules`; consumers publish and verify both artifacts together.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactClientSupportingAsset {
    pub source_path: String,
    pub asset_path: String,
    pub code: String,
    pub source_map: Option<String>,
    pub output_hash: ContentHash,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReactClientBuild {
    pub schema_version: String,
    pub entry_asset: String,
    /// Commits compiler options and resource limits without retaining host paths.
    pub config_hash: ContentHash,
    pub graph_hash: ContentHash,
    pub modules: Vec<ReactClientModuleAsset>,
    /// Ordered metadata inputs used by package selection, hashed as read.
    /// Empty graphs retain the original v1 identity and serialized shape.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_inputs: Vec<ReactClientPackageInput>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub supporting_assets: Vec<ReactClientSupportingAsset>,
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
        if self
            .package_inputs
            .windows(2)
            .any(|pair| pair[0].source_path >= pair[1].source_path)
            || self.package_inputs.iter().any(|input| {
                let path = input.source_path.as_str();
                path.contains('\\')
                    || path.chars().any(char::is_control)
                    || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            })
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
        if self
            .supporting_assets
            .windows(2)
            .any(|pair| pair[0].source_path >= pair[1].source_path)
        {
            return Err(malformed());
        }
        for asset in &self.supporting_assets {
            let origin = self
                .modules
                .iter()
                .find(|module| module.source_path == asset.source_path);
            if asset.asset_path != commonjs_factory_path(&asset.source_path)
                || !origin.is_some_and(|module| {
                    module.dependencies.iter().any(|dependency| {
                        !dependency.external && dependency.target == asset.asset_path
                    })
                })
                || !paths.insert(asset.asset_path.as_str())
                || asset.output_hash != ContentHash::compute(asset.code.as_bytes())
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
                &self.package_inputs,
                &self.supporting_assets,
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
        // The serialized hashes can be recomputed over stale assets. Bind the
        // executable imports, payload and root to the verified graph pair.
        if self.bootstrap_code != generate_hydration_bootstrap(&self.client, &self.ssr)?
            || self.index_html
                != generate_hydration_index_html(&self.client, &self.ssr, expected_hash)?
        {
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

#[derive(Default)]
struct CapturedPackages {
    /// Cache absent manifests too: one build never changes a package scope
    /// after discovering it. Existing files are keyed by canonical paths.
    paths: BTreeMap<PathBuf, Option<PathBuf>>,
    manifests: BTreeMap<PathBuf, PackageManifest>,
    inputs: BTreeMap<String, ReactClientPackageInput>,
}

impl CapturedPackages {
    fn read_manifest(
        &mut self,
        directory: &Path,
        root: &Path,
        source_bytes: &mut usize,
        max_source_bytes: usize,
    ) -> BuildResult<Option<PackageManifest>> {
        let path = directory.join("package.json");
        if let Some(canonical) = self.paths.get(&path) {
            return Ok(canonical
                .as_ref()
                .and_then(|canonical| self.manifests.get(canonical))
                .cloned());
        }
        match path.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.paths.insert(path, None);
                return Ok(None);
            }
            Err(error) => {
                return Err(ReactClientBuildError::new(
                    "FE-REACT-BUILD-READ",
                    format!("cannot inspect {}: {error}", path.display()),
                ));
            }
            Ok(_) => {}
        }
        // Never read through an unchecked package.json symlink. Canonical
        // source identity also prevents aliased packages charging it twice.
        let canonical = confined_input_file(&path, root)?;
        if !self.manifests.contains_key(&canonical) {
            let remaining = max_source_bytes.saturating_sub(*source_bytes);
            let source = read_bounded_source(
                &canonical,
                remaining.min(usize::try_from(MAX_PACKAGE_MANIFEST_BYTES).unwrap_or(usize::MAX)),
            )?;
            let manifest = PackageManifest::from_bytes(source.as_bytes()).map_err(|error| {
                ReactClientBuildError::new(
                    "FE-REACT-BUILD-PACKAGE",
                    format!("invalid {}: {error}", canonical.display()),
                )
            })?;
            *source_bytes += source.len();
            let name = source_name(&canonical, root)?;
            self.inputs.insert(
                name.clone(),
                ReactClientPackageInput {
                    source_path: name,
                    source_hash: ContentHash::compute(source.as_bytes()),
                },
            );
            self.manifests.insert(canonical.clone(), manifest);
        }
        let manifest = self.manifests.get(&canonical).cloned();
        self.paths.insert(path, Some(canonical));
        Ok(manifest)
    }
}

struct ClientSourceRequest<'a> {
    referrer: &'a Path,
    specifier: &'a str,
    require: bool,
}

fn resolve_client_source(
    request: ClientSourceRequest<'_>,
    root: &Path,
    packages: &mut CapturedPackages,
    source_bytes: &mut usize,
    max_source_bytes: usize,
) -> BuildResult<(PathBuf, BrowserModuleFormat)> {
    let ClientSourceRequest {
        referrer,
        specifier,
        require,
    } = request;
    if specifier.starts_with("./")
        || specifier.starts_with("../")
        || (require && matches!(specifier, "." | ".."))
    {
        let path = if require {
            if specifier.contains(['\\', '?', '#', '%']) || specifier.chars().any(char::is_control)
            {
                return Err(ReactClientBuildError::new(
                    "FE-REACT-BUILD-SPECIFIER",
                    "invalid relative CommonJS specifier",
                ));
            }
            let candidate = referrer.parent().ok_or_else(outside_root)?.join(specifier);
            resolve_browser_require_file(
                &candidate,
                specifier.ends_with('/')
                    || specifier.ends_with("/.")
                    || specifier.ends_with("/..")
                    || matches!(specifier, "." | ".."),
                &mut |directory| {
                    packages.read_manifest(directory, root, source_bytes, max_source_bytes)
                },
                &|path| confined_file(path, root),
                &|reason| {
                    ReactClientBuildError::new(
                        "FE-REACT-BUILD-MISSING",
                        format!("{specifier}: {reason}"),
                    )
                },
            )?
        } else {
            resolve_local_source(referrer, specifier, root)?
        };
        let format = local_source_format(&path, root, packages, source_bytes, max_source_bytes)?;
        return Ok((path, format));
    }
    if specifier.is_empty()
        || specifier.starts_with(['.', '/'])
        || specifier.contains([':', '\\', '?'])
        || specifier.chars().any(char::is_control)
        || specifier
            .strip_prefix('#')
            .unwrap_or(specifier)
            .contains('#')
    {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-SPECIFIER",
            format!("unsupported package specifier '{specifier}'"),
        ));
    }
    let target = resolve_browser_package(
        specifier,
        referrer,
        root,
        require,
        &mut |directory| packages.read_manifest(directory, root, source_bytes, max_source_bytes),
        &|path| confined_file(path, root),
        &|reason| match reason {
            ModuleResolutionFailureReason::ModuleNotFound => ReactClientBuildError::new(
                "FE-REACT-BUILD-EXTERNAL",
                format!(
                    "cannot resolve installed package '{specifier}'; declare --external {specifier}=<HTTP(S)-module-URL> or install it inside the project root",
                ),
            ),
            reason => ReactClientBuildError::new(
                "FE-REACT-BUILD-PACKAGE",
                format!("{specifier}: {reason}"),
            ),
        },
    )?;
    let path = confined_file(&target.path, root)?;
    Ok((path, target.format))
}

fn is_typescript_declaration_path(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let lower = file_name.to_ascii_lowercase();
    lower.ends_with(".d.ts") || lower.ends_with(".d.mts") || lower.ends_with(".d.cts")
}

fn local_source_format(
    path: &Path,
    root: &Path,
    packages: &mut CapturedPackages,
    source_bytes: &mut usize,
    max_source_bytes: usize,
) -> BuildResult<BrowserModuleFormat> {
    match path.extension().and_then(|extension| extension.to_str()) {
        Some("cjs") => return Ok(BrowserModuleFormat::CommonJs),
        Some("mjs" | "mts" | "jsx" | "ts" | "tsx") => {
            return Ok(BrowserModuleFormat::EsModule);
        }
        Some("json") => return Ok(BrowserModuleFormat::Unspecified),
        _ => {}
    }
    for directory in path.parent().ok_or_else(outside_root)?.ancestors() {
        if !directory.starts_with(root)
            || directory
                .file_name()
                .is_some_and(|name| name == "node_modules")
        {
            break;
        }
        if let Some(manifest) =
            packages.read_manifest(directory, root, source_bytes, max_source_bytes)?
        {
            return Ok(match manifest.browser_format() {
                BrowserModuleFormat::CommonJs => BrowserModuleFormat::CommonJsFallback,
                format => format,
            });
        }
    }
    Ok(BrowserModuleFormat::Unspecified)
}

struct PendingCommonJs {
    source: String,
    analysis: CommonJsAnalysis,
    dependencies: BTreeMap<String, String>,
    json: bool,
}

fn commonjs_error(error: crate::react_commonjs::CommonJsError) -> ReactClientBuildError {
    ReactClientBuildError::new(error.code, error.message)
}

fn record_format_hint(
    hints: &mut BTreeMap<PathBuf, BrowserModuleFormat>,
    path: &Path,
    format: BrowserModuleFormat,
) -> BuildResult<()> {
    if !matches!(
        format,
        BrowserModuleFormat::Unspecified | BrowserModuleFormat::CommonJsFallback
    ) {
        if let Some(previous) = hints.get(path)
            && *previous != format
        {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-FORMAT",
                "one canonical source was selected with conflicting module formats",
            ));
        }
        hints.insert(path.to_path_buf(), format);
    }
    Ok(())
}

fn is_commonjs_source(source: &str, path: &Path, format: BrowserModuleFormat) -> BuildResult<bool> {
    match format {
        BrowserModuleFormat::CommonJs => return Ok(true),
        BrowserModuleFormat::EsModule => return Ok(false),
        BrowserModuleFormat::Unspecified | BrowserModuleFormat::CommonJsFallback => {}
    }
    if matches!(
        path.extension().and_then(|extension| extension.to_str()),
        Some("ts" | "tsx" | "jsx")
    ) {
        return Ok(false);
    }
    fn uses_wrapper(value: &serde_json::Value) -> bool {
        match value {
            serde_json::Value::Object(fields) => {
                if fields
                    .get("Identifier")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| matches!(name, "require" | "module" | "exports"))
                {
                    return true;
                }
                fields.iter().any(|(key, value)| {
                    !(matches!(key.as_str(), "property" | "key")
                        && fields.get("computed") == Some(&serde_json::Value::Bool(false)))
                        && uses_wrapper(value)
                })
            }
            serde_json::Value::Array(values) => values.iter().any(uses_wrapper),
            _ => false,
        }
    }
    if let Ok(tree) = CanonicalEs2020Parser.parse_with_options(
        source,
        crate::ast::ParseGoal::Module,
        &crate::react_commonjs::commonjs_parser_options(),
    ) {
        if tree
            .body
            .iter()
            .any(|statement| matches!(statement, Statement::Import(_) | Statement::Export(_)))
        {
            return Ok(false);
        }
        if uses_wrapper(&serde_json::to_value(tree).map_err(serialization_error)?) {
            return Ok(true);
        }
        // Module-only syntax such as import.meta or top-level await can
        // identify ESM even without an import/export declaration. Keep the
        // compiler's existing Module interpretation when Script rejects it.
        if CanonicalEs2020Parser
            .parse_with_options(
                source,
                crate::ast::ParseGoal::Script,
                &crate::react_commonjs::commonjs_parser_options(),
            )
            .is_err()
        {
            return Ok(false);
        }
    }
    Ok(format == BrowserModuleFormat::CommonJsFallback
        || path
            .components()
            .any(|component| component.as_os_str() == "node_modules"))
}

#[derive(Debug)]
struct SourceImport {
    specifier: String,
    span: std::ops::Range<usize>,
    /// A declaration prefix for static imports. For import(), the span covers
    /// the literal, or the argument list when consuming a JSON attribute.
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
    package_inputs: Vec<ReactClientPackageInput>,
    supporting_assets: Vec<ReactClientSupportingAsset>,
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
            &captured.package_inputs,
            &captured.supporting_assets,
        )?,
        entry_asset: captured.entry_asset,
        config_hash: captured.config_hash,
        modules: captured.modules,
        package_inputs: captured.package_inputs,
        supporting_assets: captured.supporting_assets,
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
    let mut packages = CapturedPackages::default();
    let mut output_bytes = 0usize;
    let mut resolver = DeterministicModuleResolver::new("/");
    let mut format_hints = BTreeMap::new();
    let mut commonjs = BTreeMap::<String, PendingCommonJs>::new();
    let mut json_sources = BTreeMap::new();

    while let Some(path) = queue.pop_front() {
        let name = source_name(&path, &root)?;
        let language = source_language(&path)?;
        let source = read_bounded_source(&path, config.max_source_bytes - source_bytes)?;
        source_bytes += source.len();
        let format = match format_hints.get(&path) {
            Some(format) => *format,
            None => local_source_format(
                &path,
                &root,
                &mut packages,
                &mut source_bytes,
                config.max_source_bytes,
            )?,
        };
        let is_commonjs = language.is_some() && is_commonjs_source(&source, &path, format)?;
        if language.is_some() {
            record_format_hint(
                &mut format_hints,
                &path,
                if is_commonjs {
                    BrowserModuleFormat::CommonJs
                } else {
                    BrowserModuleFormat::EsModule
                },
            )?;
        }
        if is_commonjs {
            let analysis = analyze_commonjs(&source, &name, commonjs_environment(config))
                .map_err(commonjs_error)?;
            let mut dependencies = BTreeMap::new();
            let mut definition = ModuleDefinition::new(ModuleSyntax::CommonJs, source.clone())
                .require_capability(RuntimeCapability::ModuleLoad)
                .with_provenance(name.clone());
            for specifier in &analysis.requires {
                if config.externals.contains_key(specifier) {
                    return Err(ReactClientBuildError::new(
                        "FE-REACT-BUILD-COMMONJS",
                        format!(
                            "{name}: synchronous require('{specifier}') cannot load an external ESM provider"
                        ),
                    ));
                }
                let (dependency, format) = resolve_client_source(
                    ClientSourceRequest {
                        referrer: &path,
                        specifier,
                        require: true,
                    },
                    &root,
                    &mut packages,
                    &mut source_bytes,
                    config.max_source_bytes,
                )?;
                record_format_hint(&mut format_hints, &dependency, format)?;
                let dependency_name = source_name(&dependency, &root)?;
                definition.dependencies.push(ModuleDependency::new(
                    format!("/{dependency_name}"),
                    ImportStyle::Require,
                ));
                dependencies.insert(specifier.clone(), dependency_name);
                if queued.insert(dependency.clone()) {
                    if queued.len() > config.max_modules {
                        return Err(ReactClientBuildError::new(
                            "FE-REACT-BUILD-LIMIT",
                            "module count exceeds the build budget",
                        ));
                    }
                    queue.push_back(dependency);
                }
            }
            resolver
                .register_workspace_module(format!("/{name}"), definition)
                .map_err(|error| {
                    ReactClientBuildError::new("FE-REACT-BUILD-RESOLVE", error.to_string())
                })?;
            commonjs.insert(
                name,
                PendingCommonJs {
                    source,
                    analysis,
                    dependencies,
                    json: false,
                },
            );
            continue;
        }
        if language.is_none() {
            json_sources.insert(name.clone(), source.clone());
        }
        let mut compile_config = config.compile.clone();
        compile_config.lowering_config.source_file = Some(name.clone());
        let (generated_code, source_map, syntax, typed_hostcall_annotations) = match language {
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
                    compiled.typed_hostcall_annotations,
                )
            }
            None => {
                let (code, map) = compile_json_module(
                    &source,
                    &name,
                    compile_config.generate_source_maps,
                    config.max_output_bytes - output_bytes,
                )?;
                (code, map, ModuleSyntax::Json, None)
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
        .with_typed_hostcall_annotations(typed_hostcall_annotations.clone())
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
                let (dependency, format) = resolve_client_source(
                    ClientSourceRequest {
                        referrer: &path,
                        specifier,
                        require: false,
                    },
                    &root,
                    &mut packages,
                    &mut source_bytes,
                    config.max_source_bytes,
                )?;
                record_format_hint(&mut format_hints, &dependency, format)?;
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
                // Keep the same line count even when a multi-line JSON options
                // object becomes part of the mapped specifier replacement.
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
        let typed_hostcall_annotations =
            remap_typed_hostcall_annotations(typed_hostcall_annotations, &generated_code, &edits)?;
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
        let typed_provenance_bytes = typed_hostcall_annotations
            .as_ref()
            .map(serde_json::to_vec)
            .transpose()
            .map_err(serialization_error)?
            .map_or(0, |bytes| bytes.len());
        output_bytes = output_bytes
            .checked_add(code.len())
            .and_then(|total| total.checked_add(source_map.as_ref().map_or(0, String::len)))
            .and_then(|total| total.checked_add(typed_provenance_bytes))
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
                typed_hostcall_annotations,
                source_map,
                dependencies,
            },
        );
    }

    // JSON required by a CommonJS module must share one identity with ESM
    // default imports. Replace its direct ESM producer with one lazy factory
    // and a facade; ordinary JSON-only ESM graphs keep their existing bytes.
    let required_json: BTreeSet<_> = commonjs
        .values()
        .flat_map(|pending| pending.dependencies.values())
        .filter(|name| json_sources.contains_key(*name))
        .cloned()
        .collect();
    for name in required_json {
        let previous = modules.remove(&name).expect("captured JSON module");
        output_bytes -= previous.code.len() + previous.source_map.as_ref().map_or(0, String::len);
        commonjs.insert(
            name.clone(),
            PendingCommonJs {
                source: json_sources.remove(&name).expect("captured JSON source"),
                analysis: CommonJsAnalysis::default(),
                dependencies: BTreeMap::new(),
                json: true,
            },
        );
    }
    for (name, pending) in &commonjs {
        for dependency in pending.dependencies.values() {
            if !commonjs.contains_key(dependency) {
                return Err(ReactClientBuildError::new(
                    "FE-REACT-BUILD-COMMONJS",
                    format!("{name}: synchronous require of ES module {dependency} is unsupported"),
                ));
            }
        }
    }
    let mut export_names: BTreeMap<_, _> = commonjs
        .iter()
        .map(|(name, pending)| (name.clone(), pending.analysis.named_exports.clone()))
        .collect();
    // Propagate each discovered export once per edge, including through cycles.
    // Bound the names before expanding facades: a cyclic reexport graph cannot
    // multiply a large export set without paying the existing output budget.
    let mut reverse_reexports = BTreeMap::<&str, BTreeSet<&str>>::new();
    for (name, pending) in &commonjs {
        for request in &pending.analysis.reexports {
            if let Some(dependency) = pending.dependencies.get(request) {
                reverse_reexports
                    .entry(dependency)
                    .or_default()
                    .insert(name);
            }
        }
    }
    let mut names_to_publish = VecDeque::new();
    let mut export_name_bytes = 0usize;
    for (module, names) in &export_names {
        for name in names {
            export_name_bytes = export_name_bytes
                .checked_add(name.len())
                .filter(|bytes| *bytes <= config.max_output_bytes)
                .ok_or_else(|| {
                    ReactClientBuildError::new(
                        "FE-REACT-BUILD-LIMIT",
                        "CommonJS export names exceed the output budget",
                    )
                })?;
            names_to_publish.push_back((module.clone(), name.clone()));
        }
    }
    while let Some((module, name)) = names_to_publish.pop_front() {
        if let Some(dependents) = reverse_reexports.get(module.as_str()) {
            for dependent in dependents {
                let target = export_names
                    .get_mut(*dependent)
                    .expect("captured CommonJS names");
                if !target.contains(&name) {
                    export_name_bytes = export_name_bytes
                        .checked_add(name.len())
                        .filter(|bytes| *bytes <= config.max_output_bytes)
                        .ok_or_else(|| {
                            ReactClientBuildError::new(
                                "FE-REACT-BUILD-LIMIT",
                                "CommonJS reexports exceed the output budget",
                            )
                        })?;
                    target.insert(name.clone());
                    names_to_publish.push_back(((*dependent).to_string(), name.clone()));
                }
            }
        }
    }
    let mut supporting_assets = Vec::new();
    if queued.len().saturating_add(commonjs.len()) > config.max_modules {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-LIMIT",
            "source modules and CommonJS factories exceed the build budget",
        ));
    }
    for (name, pending) in &commonjs {
        let dependencies: BTreeMap<_, _> = pending
            .dependencies
            .iter()
            .map(|(specifier, target)| {
                (
                    specifier.clone(),
                    relative_asset_url(&commonjs_factory_path(target)),
                )
            })
            .collect();
        let json_body;
        let body = if pending.json {
            let (json_code, _) = compile_json_module(
                &pending.source,
                name,
                false,
                config.max_output_bytes.saturating_sub(output_bytes),
            )?;
            let expression = json_code
                .strip_suffix("export default __franken_json;\n")
                .expect("JSON producer suffix");
            json_body = format!("'use strict';\n{expression}module.exports = __franken_json;\n");
            json_body.as_str()
        } else {
            pending.source.as_str()
        };
        let factory_path = commonjs_factory_path(name);
        let mut factory =
            emit_commonjs_factory(body, name, &dependencies, commonjs_environment(config))
                .map_err(commonjs_error)?;
        let source_map = config
            .compile
            .generate_source_maps
            .then(|| {
                commonjs_source_map(
                    &pending.source,
                    &factory,
                    name,
                    &factory_path,
                    if pending.json { 2 } else { 0 },
                )
            })
            .transpose()?;
        if source_map.is_some() {
            factory.push_str(&format!(
                "\n//# sourceMappingURL={}.map\n",
                factory_path
                    .strip_prefix("modules/")
                    .expect("factory prefix")
            ));
        }
        let facade = emit_commonjs_facade(&relative_asset_url(&factory_path), &export_names[name])
            .map_err(commonjs_error)?;
        for code in [&factory, &facade] {
            CanonicalEs2020Parser
                .parse_with_options(
                    code.as_str(),
                    crate::ast::ParseGoal::Module,
                    &crate::react_commonjs::commonjs_parser_options(),
                )
                .map_err(|error| {
                    ReactClientBuildError::new("FE-REACT-BUILD-EMIT", format!("{name}: {error}"))
                })?;
        }
        output_bytes = output_bytes
            .checked_add(factory.len())
            .and_then(|size| size.checked_add(facade.len()))
            .and_then(|size| size.checked_add(source_map.as_ref().map_or(0, String::len)))
            .ok_or_else(|| {
                ReactClientBuildError::new("FE-REACT-BUILD-LIMIT", "CommonJS output size overflow")
            })?;
        if output_bytes > config.max_output_bytes {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-LIMIT",
                "generated CommonJS output exceeds the build budget",
            ));
        }
        let mut published_dependencies = vec![ReactClientDependency {
            specifier: relative_asset_url(&factory_path),
            target: factory_path.clone(),
            external: false,
        }];
        published_dependencies.extend(pending.dependencies.iter().map(|(specifier, target)| {
            ReactClientDependency {
                specifier: specifier.clone(),
                target: asset_path(target),
                external: false,
            }
        }));
        supporting_assets.push(ReactClientSupportingAsset {
            source_path: name.clone(),
            asset_path: factory_path,
            output_hash: ContentHash::compute(factory.as_bytes()),
            code: factory,
            source_map,
        });
        modules.insert(
            name.clone(),
            ReactClientModuleAsset {
                source_path: name.clone(),
                asset_path: asset_path(name),
                source_hash: ContentHash::compute(pending.source.as_bytes()),
                output_hash: ContentHash::compute(facade.as_bytes()),
                code: facade,
                typed_hostcall_annotations: None,
                source_map: None,
                dependencies: published_dependencies,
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

    let package_inputs: Vec<_> = packages.inputs.into_values().collect();
    if !package_inputs.is_empty() {
        // Account the new serialized metadata alongside code and maps. A
        // complete pretty-printed field includes punctuation and indentation
        // conservatively for both compact and pretty graph consumers, without
        // changing the historical limit for builds with no package metadata.
        output_bytes = output_bytes
            .checked_add(
                serde_json::to_vec_pretty(&BTreeMap::from([("package_inputs", &package_inputs)]))
                    .map_err(serialization_error)?
                    .len(),
            )
            .ok_or_else(|| {
                ReactClientBuildError::new("FE-REACT-BUILD-LIMIT", "package metadata size overflow")
            })?;
        if output_bytes > config.max_output_bytes {
            return Err(ReactClientBuildError::new(
                "FE-REACT-BUILD-LIMIT",
                "package metadata and generated output exceed the build budget",
            ));
        }
    }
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
        package_inputs,
        supporting_assets,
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

const MAX_RENDER_PHASE_UPDATES = 25;
let currentComponent = null;
const contextRecords = new WeakMap();
const contextTypes = new WeakMap();
const componentWrappers = new WeakMap();
const classUpdateQueues = new WeakMap();
const emptyContext = {};
const emptyRefs = {};
let contextStack = [];
let legacyContext = emptyContext;

function renderingComponent() {
  if (currentComponent === null) {
    throw new Error("Invalid hook call: hooks can only be called inside a function component");
  }
  return currentComponent;
}

function nextHook() {
  const component = renderingComponent();
  const index = component.cursor++;
  if (index === component.hooks.length) {
    if (component.rerenders > 0) {
      throw new Error("Rendered more hooks than during the previous render");
    }
    component.hooks.push({ initialized: false });
  }
  return component.hooks[index];
}

// React 18 hydration identifies a position by the one-based slots at each
// fork, with the earliest slot in the low bits. Reserve the width of the
// whole sibling list, including empty children. Spill complete base-32
// digits before a new slot would exceed the 30-bit working word.
function childTree(parent, count, index) {
  let bits = parent.bits;
  let width = parent.width;
  let suffix = parent.suffix;
  const slotWidth = 32 - Math.clz32(count);
  if (width + slotWidth > 30) {
    const spill = width - width % 5;
    suffix = (bits & ((1 << spill) - 1)).toString(32) + suffix;
    bits = bits >>> spill;
    width -= spill;
  }
  return { bits: bits | ((index + 1) << width), width: width + slotWidth, suffix: suffix };
}

export function useId() {
  const component = renderingComponent();
  const tree = component.tree;
  const local = component.idCount++;
  return ":R" + tree.bits.toString(32) + tree.suffix +
    (local === 0 ? "" : "H" + local.toString(32)) + ":";
}

function renderComponent(type, props, tree, ref, forwardReference) {
  const previous = currentComponent;
  const component = { hooks: [], cursor: 0, rerenders: 0, pending: false, tree: tree, idCount: 0 };
  const context = forwardReference ? ref : maskedLegacyContext(type);
  currentComponent = component;
  try {
    let rendered;
    do {
      component.cursor = 0;
      component.idCount = 0;
      component.pending = false;
      rendered = type(props, context);
      if (component.pending) {
        component.rerenders += 1;
      }
    } while (component.pending);
    // Only components that used an ID need a distinct slot for their child.
    return { node: rendered, tree: component.idCount === 0 ? tree : childTree(tree, 1, 0) };
  } finally {
    currentComponent = previous;
  }
}

const classUpdater = {
  isMounted: function() { return false; },
  enqueueSetState: function(instance, update) {
    const queue = classUpdateQueues.get(instance);
    if (queue !== undefined && queue.updates !== null) {
      queue.updates.push(update);
    }
  },
  enqueueReplaceState: function(instance, state) {
    const queue = classUpdateQueues.get(instance);
    if (queue !== undefined && queue.updates !== null) {
      queue.updates = [state];
      queue.replace = true;
    }
  },
  enqueueForceUpdate: function() {}
};

const unmountedClassUpdater = {
  isMounted: function() { return false; },
  enqueueSetState: function() {},
  enqueueReplaceState: function() {},
  enqueueForceUpdate: function() {}
};

export function Component(props, context, updater) {
  this.props = props;
  this.context = context;
  this.refs = emptyRefs;
  this.updater = updater || unmountedClassUpdater;
}
Component.prototype.isReactComponent = {};
Component.prototype.setState = function(update, callback) {
  if (update !== null && update !== undefined &&
      typeof update !== "object" && typeof update !== "function") {
    throw new Error("setState requires an object, a function, or null");
  }
  this.updater.enqueueSetState(this, update, callback, "setState");
};
Component.prototype.forceUpdate = function(callback) {
  this.updater.enqueueForceUpdate(this, callback, "forceUpdate");
};

export function PureComponent(props, context, updater) {
  Component.call(this, props, context, updater);
}
PureComponent.prototype = Object.assign(Object.create(Component.prototype), Component.prototype);
PureComponent.prototype.constructor = PureComponent;
PureComponent.prototype.isPureReactComponent = true;

function isClassComponent(type) {
  return type.prototype && type.prototype.isReactComponent;
}

function maskedLegacyContext(type) {
  const types = type.contextTypes;
  if (types === undefined || types === null) {
    return emptyContext;
  }
  const masked = {};
  for (const name in types) {
    masked[name] = legacyContext[name];
  }
  return masked;
}

function classContext(type, maskedContext) {
  const contextType = type.contextType;
  return contextType !== null && typeof contextType === "object"
    ? readContext(contextType) : maskedContext;
}

function applyClassUpdates(instance, queue, props, context) {
  const updates = queue.updates;
  // A server mount has one update pass. Updates enqueued by an updater or
  // render are not mounted client work and must not extend this queue.
  queue.updates = null;
  if (updates === null || updates.length === 0) {
    return;
  }
  let state = queue.replace ? updates[0] : instance.state;
  let copied = false;
  for (let i = queue.replace ? 1 : 0; i < updates.length; i++) {
    let partial = updates[i];
    if (typeof partial === "function") {
      partial = partial.call(instance, state, props, context);
    }
    if (partial !== null && partial !== undefined) {
      if (!copied) {
        state = Object.assign({}, state, partial);
        copied = true;
      } else {
        Object.assign(state, partial);
      }
    }
  }
  instance.state = state;
}

function runLegacyClassMount(instance, props, maskedContext) {
  const queue = { updates: [], replace: false };
  classUpdateQueues.set(instance, queue);
  try {
    const initialState = instance.state;
    if (typeof instance.componentWillMount === "function") {
      instance.componentWillMount();
    }
    if (typeof instance.UNSAFE_componentWillMount === "function") {
      instance.UNSAFE_componentWillMount();
    }
    // Legacy direct state assignment replaces the whole pending mount
    // queue, including updates already enqueued by either mount method.
    if (instance.state !== initialState) {
      classUpdater.enqueueReplaceState(instance, instance.state);
    }
    applyClassUpdates(instance, queue, props, maskedContext);
  } finally {
    classUpdateQueues.delete(instance);
  }
}

function renderClassComponent(type, props, depth, stats, tree) {
  const previousComponent = currentComponent;
  const previousLegacyContext = legacyContext;
  currentComponent = null;
  try {
    const maskedContext = type.contextTypes === undefined || type.contextTypes === null
      ? emptyContext : maskedLegacyContext(type);
    const contextType = type.contextType;
    const resolvedContext = contextType !== undefined && contextType !== null &&
        typeof contextType === "object"
      ? readContext(contextType) : maskedContext;
    const instance = new type(props, resolvedContext);
    if (instance.state === undefined) {
      instance.state = null;
    }
    instance.updater = classUpdater;
    instance.props = props;
    instance.context = type.contextType === contextType
      ? resolvedContext : classContext(type, maskedContext);
    const getDerivedStateFromProps = type.getDerivedStateFromProps;
    if (typeof getDerivedStateFromProps === "function") {
      const partial = getDerivedStateFromProps(props, instance.state);
      if (partial !== null && partial !== undefined) {
        instance.state = Object.assign({}, instance.state, partial);
      }
    } else if (
        (instance.componentWillMount !== undefined ||
         instance.UNSAFE_componentWillMount !== undefined) &&
        typeof instance.getSnapshotBeforeUpdate !== "function" &&
        (typeof instance.componentWillMount === "function" ||
         typeof instance.UNSAFE_componentWillMount === "function")) {
      runLegacyClassMount(instance, props, maskedContext);
    }
    const rendered = instance.render();
    const childTypes = type.childContextTypes;
    if (childTypes !== undefined && childTypes !== null &&
        typeof instance.getChildContext === "function") {
      const childContext = instance.getChildContext();
      for (const name in childContext) {
        if (!(name in childTypes)) {
          throw new Error("getChildContext returned undeclared context key " + name);
        }
      }
      legacyContext = Object.assign({}, legacyContext, childContext);
    }
    return renderNode(rendered, depth + 1, stats, tree);
  } finally {
    currentComponent = previousComponent;
    legacyContext = previousLegacyContext;
  }
}

function stateReducer(state, action) {
  return typeof action === "function" ? action(state) : action;
}

function initialState(value) {
  return typeof value === "function" ? value() : value;
}

export function useState(value) {
  return useReducer(stateReducer, value, initialState);
}

export function useReducer(reducer, value, initialize) {
  const component = renderingComponent();
  const hook = nextHook();
  if (!hook.initialized) {
    hook.state = initialize === undefined ? value : initialize(value);
    hook.queue = [];
    hook.dispatch = function(action) {
      // Server renders have no mounted client state to update. Only an update
      // scheduled by this component during its own render creates another pass.
      if (currentComponent !== component) {
        return;
      }
      if (component.rerenders >= MAX_RENDER_PHASE_UPDATES) {
        throw new Error("Too many re-renders. React limits the number of renders to prevent an infinite loop.");
      }
      hook.queue.push(action);
      component.pending = true;
    };
    hook.initialized = true;
  } else {
    // Detach before calling guest reducers: updates they schedule belong to
    // the next pass and must not extend the queue currently being consumed.
    const queued = hook.queue;
    hook.queue = [];
    for (let i = 0; i < queued.length; i++) {
      hook.state = reducer(hook.state, queued[i]);
    }
  }
  return [hook.state, hook.dispatch];
}

export function useMemo(create, dependencies) {
  const hook = nextHook();
  const deps = dependencies === undefined ? null : dependencies;
  if (hook.initialized && deps !== null && hook.dependencies !== null) {
    let equal = deps.length === hook.dependencies.length;
    for (let i = 0; equal && i < deps.length; i++) {
      equal = Object.is(deps[i], hook.dependencies[i]);
    }
    if (equal) {
      return hook.value;
    }
  }
  const value = create();
  hook.value = value;
  hook.dependencies = deps;
  hook.initialized = true;
  return value;
}

export function useCallback(callback, dependencies) {
  return useMemo(function() { return callback; }, dependencies);
}

export function useRef(value) {
  const hook = nextHook();
  if (!hook.initialized) {
    hook.value = { current: value };
    hook.initialized = true;
  }
  return hook.value;
}

export function createRef() {
  return { current: null };
}

export function forwardRef(render) {
  const component = { render: render };
  componentWrappers.set(component, "forward_ref");
  return component;
}

export function memo(type, compare) {
  const component = { type: type, compare: compare === undefined ? null : compare };
  componentWrappers.set(component, "memo");
  return component;
}

function isComponentType(type) {
  return typeof type === "function" || componentWrappers.has(type);
}

function componentDefaultProps(type) {
  return type !== null && type !== undefined && type.defaultProps
    ? type.defaultProps : undefined;
}

function applyDefaultProps(props, defaults) {
  if (defaults !== null && defaults !== undefined) {
    for (const name in defaults) {
      if (props[name] === undefined) {
        props[name] = defaults[name];
      }
    }
  }
}

function resolveDefaultProps(type, props) {
  const defaults = componentDefaultProps(type);
  if (defaults === null || defaults === undefined) {
    return props;
  }
  const resolved = {};
  const keys = Object.keys(props);
  for (let i = 0; i < keys.length; i++) {
    resolved[keys[i]] = props[keys[i]];
  }
  applyDefaultProps(resolved, defaults);
  return resolved;
}

export function createContext(defaultValue) {
  const context = {};
  const provider = {};
  const consumer = {};
  context.Provider = provider;
  context.Consumer = consumer;
  contextRecords.set(context, { defaultValue: defaultValue });
  contextTypes.set(provider, { context: context, provider: true });
  contextTypes.set(consumer, { context: context, provider: false });
  return context;
}

function readContext(context) {
  const record = contextRecords.get(context);
  if (record === undefined) {
    throw new TypeError("useContext requires a context created by createContext");
  }
  for (let i = contextStack.length - 1; i >= 0; i--) {
    if (contextStack[i].context === context) {
      return contextStack[i].value;
    }
  }
  return record.defaultValue;
}

export function useContext(context) {
  renderingComponent();
  return readContext(context);
}

// Server rendering never mounts effects, attaches imperative refs, or runs
// cleanup callbacks. Keep the hook-call boundary without allocating hook slots.
export function useEffect() { renderingComponent(); }
export function useLayoutEffect() { renderingComponent(); }
export function useInsertionEffect() { renderingComponent(); }
export function useImperativeHandle() { renderingComponent(); }
export function useDebugValue() { renderingComponent(); }

export function useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot) {
  renderingComponent();
  if (getServerSnapshot === undefined) {
    throw new Error("Missing getServerSnapshot, which is required for server-rendered content");
  }
  return getServerSnapshot();
}

const VOID_TAGS = {
  area: true, base: true, br: true, col: true, embed: true, hr: true,
  img: true, input: true, keygen: true, link: true, meta: true, param: true,
  source: true, track: true, wbr: true
};
const BOOLEAN_ATTRS = {
  allowFullScreen: true, async: true, autoFocus: true, autoPlay: true,
  checked: true, controls: true, default: true, defer: true, disabled: true,
  disablePictureInPicture: true, disableRemotePlayback: true,
  formNoValidate: true, hidden: true, itemScope: true, loop: true,
  multiple: true, muted: true, noModule: true, noValidate: true, open: true,
  playsInline: true, readOnly: true, required: true, reversed: true,
  scoped: true, seamless: true, selected: true
};
const BOOLEAN_STRING_ATTRS = {
  contentEditable: "contenteditable", draggable: "draggable",
  spellCheck: "spellcheck", value: "value", autoReverse: "autoReverse",
  externalResourcesRequired: "externalResourcesRequired",
  focusable: "focusable", preserveAlpha: "preserveAlpha"
};
const ATTRIBUTE_ALIASES = {
  acceptCharset: "accept-charset", className: "class", htmlFor: "for",
  httpEquiv: "http-equiv", tabIndex: "tabindex", crossOrigin: "crossorigin",
  formAction: "formaction", xlinkHref: "xlink:href"
};
const NUMERIC_ATTRS = {
  cols: true, rows: true, size: true, span: true, rowSpan: false, start: false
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
  let ref = null;
  if (config !== null && config !== undefined) {
    if (config.key !== undefined) {
      key = String(config.key);
    }
    if (config.ref !== undefined) {
      ref = config.ref;
    }
    const keys = Object.keys(config);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k !== "key" && k !== "ref" && k !== "__self" && k !== "__source") {
        props[k] = config[k];
      }
    }
  }
  if (type !== null && type !== undefined) {
    const defaults = type.defaultProps;
    if (defaults) {
      applyDefaultProps(props, defaults);
    }
  }
  return { "$$typeof": ELEMENT_TAG, type: type, key: key, ref: ref, props: props };
}

export const jsxs = jsx;

export function jsxDEV(type, config, maybeKey) {
  return jsx(type, config, maybeKey);
}

export function createElement(type, config) {
  if (arguments.length <= 2 && (config === null || config === undefined)) {
    const props = {};
    if (type !== null && type !== undefined) {
      const defaults = type.defaultProps;
      if (defaults) {
        applyDefaultProps(props, defaults);
      }
    }
    return { "$$typeof": ELEMENT_TAG, type: type, key: null, ref: null, props: props };
  }
  const props = {};
  let key = null;
  let ref = null;
  if (config !== null && config !== undefined) {
    if (config.ref !== undefined) {
      ref = config.ref;
    }
    if (config.key !== undefined) {
      key = String(config.key);
    }
    const keys = Object.keys(config);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      if (k !== "key" && k !== "ref" && k !== "__self" && k !== "__source") {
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
  if (type !== null && type !== undefined) {
    const defaults = type.defaultProps;
    if (defaults) {
      applyDefaultProps(props, defaults);
    }
  }
  return { "$$typeof": ELEMENT_TAG, type: type, key: key, ref: ref, props: props };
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
  let ref = element.ref;
  if (config !== null && config !== undefined) {
    if (config.ref !== undefined) {
      ref = config.ref;
    }
    if (config.key !== undefined) {
      key = String(config.key);
    }
    const defaults = componentDefaultProps(element.type);
    const nextKeys = Object.keys(config);
    for (let i = 0; i < nextKeys.length; i++) {
      const k = nextKeys[i];
      if (k !== "key" && k !== "ref" && k !== "__self" && k !== "__source") {
        merged[k] = config[k] === undefined && defaults !== undefined
          ? defaults[k] : config[k];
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
  return { "$$typeof": ELEMENT_TAG, type: element.type, key: key, ref: ref, props: merged };
}

function childKeyPart(child, index) {
  if (child !== null && typeof child === "object" && child.key != null) {
    const key = "" + child.key;
    let escaped = "$";
    for (let i = 0; i < key.length; i++) {
      const ch = key.charAt(i);
      escaped += ch === "=" ? "=0" : ch === ":" ? "=2" : ch;
    }
    return escaped;
  }
  return index.toString(36);
}

function escapeMappedChildKey(key) {
  // Slashes separate a mapped result's key from its source child's key.
  // Escape each run once so repeated mapping preserves its boundaries.
  let escaped = "";
  for (let i = 0; i < key.length; i++) {
    const ch = key.charAt(i);
    escaped += ch;
    if (ch === "/" && key.charAt(i + 1) !== "/") {
      escaped += "/";
    }
  }
  return escaped;
}

function visitChildren(children, path, depth, visit) {
  if (depth > MAX_RENDER_DEPTH) {
    throw new RangeError("React.Children traversal exceeded maximum depth");
  }
  const kind = typeof children;
  if (children === undefined || kind === "boolean") {
    children = null;
  }
  if (children === null || kind === "string" || kind === "number" || isValidElement(children)) {
    visit(children, path, depth);
    return;
  }
  const prefix = path === "" ? "." : path + ":";
  if (Array.isArray(children)) {
    // Keep traversal live: callbacks can change later entries or append children.
    for (let i = 0; i < children.length; i++) {
      const child = children[i];
      visitChildren(child, prefix + childKeyPart(child, i), depth + 1, visit);
    }
    return;
  }
  if (kind === "object") {
    const iteratorMethod = children[Symbol.iterator] || children["@@iterator"];
    if (typeof iteratorMethod === "function") {
      const iterator = iteratorMethod.call(children);
      let index = 0;
      while (true) {
        const step = iterator.next();
        if (step.done) {
          return;
        }
        const child = step.value;
        visitChildren(child, prefix + childKeyPart(child, index++), depth + 1, visit);
      }
    }
    throw new Error("Objects are not valid as a React child");
  }
  // React 18 does not traverse function, symbol, or bigint children.
}

function appendMappedChild(mapped, child, path, prefix, depth, out) {
  // A single root child obtains its key after the callback. Array/iterator
  // positions already captured their path before visiting the child.
  if (path === "") {
    path = "." + childKeyPart(child, 0);
  }
  if (Array.isArray(mapped)) {
    const nestedPrefix = prefix + escapeMappedChildKey(path) + "/";
    visitChildren(mapped, "", depth + 1, function(value, nestedPath, nestedDepth) {
      appendMappedChild(value, value, nestedPath, nestedPrefix, nestedDepth, out);
    });
  } else if (mapped !== null && mapped !== undefined) {
    if (isValidElement(mapped)) {
      let key = prefix;
      if (mapped.key && (!child || child.key !== mapped.key)) {
        key += escapeMappedChildKey("" + mapped.key) + "/";
      }
      key += path;
      // Preserve the original props/ref without re-running default props or
      // treating a retained ref as a newly supplied cloneElement override.
      mapped = {
        "$$typeof": ELEMENT_TAG,
        type: mapped.type,
        key: key,
        ref: mapped.ref,
        props: mapped.props
      };
    }
    out.push(mapped);
  }
}

export const Children = {
  toArray: function(children) {
    const out = [];
    if (children !== null && children !== undefined) {
      visitChildren(children, "", 0, function(child, path, depth) {
        appendMappedChild(child, child, path, "", depth, out);
      });
    }
    return out;
  },
  count: function(children) {
    let count = 0;
    if (children !== null && children !== undefined) {
      visitChildren(children, "", 0, function(child, path) {
        count += 1;
        if (path === "") {
          childKeyPart(child, 0);
        }
      });
    }
    return count;
  },
  map: function(children, fn, thisArg) {
    if (children === null || children === undefined) {
      return children;
    }
    const out = [];
    let index = 0;
    visitChildren(children, "", 0, function(child, path, depth) {
      appendMappedChild(fn.call(thisArg, child, index++), child, path, "", depth, out);
    });
    return out;
  },
  forEach: function(children, fn, thisArg) {
    if (children === null || children === undefined) {
      return;
    }
    let index = 0;
    visitChildren(children, "", 0, function(child, path) {
      fn.call(thisArg, child, index++);
      if (path === "") {
        childKeyPart(child, 0);
      }
    });
  },
  only: function(children) {
    if (!isValidElement(children)) {
      throw new Error("React.Children.only expected to receive a single React element child");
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

// React's ordinary DOM props and custom-element attributes have different
// contracts. In particular, escaping an ordinary on* prop does not make it
// safe: the browser would still compile its value as an event handler.
function hasAttributeKind(table, name) {
  return Object.prototype.hasOwnProperty.call(table, name);
}

function isCustomSsrElement(tag, props) {
  if (hasAttributeKind(VOID_TAGS, tag)) {
    return false;
  }
  switch (tag) {
    case "select": case "option": case "textarea": case "menuitem":
    case "title": case "listing": case "pre": case "html":
    case "annotation-xml": case "color-profile": case "font-face":
    case "font-face-src": case "font-face-uri": case "font-face-format":
    case "font-face-name": case "missing-glyph":
      return false;
    default:
      return tag.indexOf("-") !== -1 || typeof props.is === "string";
  }
}

function renderAttribute(name, value, customElement) {
  if (value === null || value === undefined ||
      typeof value === "function" || typeof value === "symbol" ||
      name === "suppressContentEditableWarning" || name === "suppressHydrationWarning") {
    return "";
  }
  let attrName = name;
  if (!customElement) {
    const lowerName = name.toLowerCase();
    if ((name.length > 2 && lowerName.indexOf("on") === 0) ||
        name === "defaultValue" || name === "defaultChecked" || name === "innerHTML") {
      return "";
    }
    if (hasAttributeKind(BOOLEAN_ATTRS, name)) {
      return value ? " " + lowerName + "=\"\"" : "";
    }
    if (name === "capture" || name === "download") {
      if (value === false) {
        return "";
      }
      if (value === true) {
        return " " + name + "=\"\"";
      }
    } else if (hasAttributeKind(BOOLEAN_STRING_ATTRS, name)) {
      attrName = BOOLEAN_STRING_ATTRS[name];
    } else {
      if (typeof value === "boolean" &&
          lowerName.indexOf("aria-") !== 0 && lowerName.indexOf("data-") !== 0) {
        return "";
      }
      if (hasAttributeKind(NUMERIC_ATTRS, name)) {
        if (isNaN(value) || (NUMERIC_ATTRS[name] && !(value >= 1))) {
          return "";
        }
        attrName = lowerName;
      } else if (hasAttributeKind(ATTRIBUTE_ALIASES, name)) {
        attrName = ATTRIBUTE_ALIASES[name];
      }
    }
  }
  if (!isValidTagOrAttrName(attrName)) {
    return "";
  }
  // Attribute coercion uses the default hint. Do not coerce omitted props:
  // event objects and symbols must never run guest conversion hooks here.
  return " " + attrName + "=\"" + escapeHtml("" + value) + "\"";
}

function selectedValueForChildren(tag, props, selectedValue) {
  switch (tag) {
    case "select":
      // Match React's child-format context after ordinary attributes have
      // been visited. These reads also honor non-enumerable values/accessors.
      return props.value != null ? props.value : props.defaultValue;
    case "svg":
    case "math":
    case "foreignObject":
    case "table":
    case "thead":
    case "tbody":
    case "tfoot":
    case "colgroup":
    case "tr":
      return null;
    default:
      return selectedValue;
  }
}

function isSelectedOption(value, selected, children, selectedValue) {
  if (selectedValue === null || selectedValue === undefined) {
    return Boolean(selected);
  }
  let stringValue;
  if (value !== null && value !== undefined) {
    stringValue = "" + value;
  } else {
    stringValue = "";
    Children.forEach(children, function(child) {
      if (child !== null && child !== undefined) {
        stringValue += child;
      }
    });
  }
  if (Array.isArray(selectedValue)) {
    // Coerce in order for each option; caching these strings would suppress
    // observable conversions and mutations performed by guest objects.
    for (let i = 0; i < selectedValue.length; i++) {
      if ("" + selectedValue[i] === stringValue) {
        return true;
      }
    }
    return false;
  }
  return "" + selectedValue === stringValue;
}

function renderNode(node, depth, stats, tree) {
  let type;
  let props;
  while (true) {
    if (depth > MAX_RENDER_DEPTH) {
      throw new RangeError("SSR render exceeded maximum element depth");
    }
    if (node === null || node === undefined) {
      return "";
    }
    if (typeof node === "object" && node["$$typeof"] === ELEMENT_TAG &&
        (node.length === undefined || !Array.isArray(node))) {
      type = node.type;
      props = node.props || {};
      if (typeof type === "function") {
        const proto = type.prototype;
        if (proto !== undefined && proto !== null && proto.isReactComponent) {
          if (currentComponent !== null) {
            return renderClassComponent(type, props, depth, stats, tree);
          }
          const maskedContext = type.contextTypes === undefined || type.contextTypes === null
            ? emptyContext : maskedLegacyContext(type);
          const contextType = type.contextType;
          const resolvedContext = contextType !== undefined && contextType !== null &&
              typeof contextType === "object"
            ? readContext(contextType) : maskedContext;
          const instance = new type(props, resolvedContext);
          if (instance.state === undefined) {
            instance.state = null;
          }
          instance.updater = classUpdater;
          instance.props = props;
          instance.context = type.contextType === contextType
            ? resolvedContext : classContext(type, maskedContext);
          const getDerivedStateFromProps = type.getDerivedStateFromProps;
          if (typeof getDerivedStateFromProps === "function") {
            const partial = getDerivedStateFromProps(props, instance.state);
            if (partial !== null && partial !== undefined) {
              instance.state = Object.assign({}, instance.state, partial);
            }
          } else if (
              (instance.componentWillMount !== undefined ||
               instance.UNSAFE_componentWillMount !== undefined) &&
              typeof instance.getSnapshotBeforeUpdate !== "function" &&
              (typeof instance.componentWillMount === "function" ||
               typeof instance.UNSAFE_componentWillMount === "function")) {
            runLegacyClassMount(instance, props, maskedContext);
          }
          const rendered = instance.render();
          const childTypes = type.childContextTypes;
          if (childTypes !== undefined && childTypes !== null &&
              typeof instance.getChildContext === "function") {
            const previousLegacyContext = legacyContext;
            const childContext = instance.getChildContext();
            for (const name in childContext) {
              if (!(name in childTypes)) {
                throw new Error("getChildContext returned undeclared context key " + name);
              }
            }
            legacyContext = Object.assign({}, legacyContext, childContext);
            try {
              return renderNode(rendered, depth + 1, stats, tree);
            } finally {
              legacyContext = previousLegacyContext;
            }
          }
          node = rendered;
          depth += 1;
          continue;
        }
        const result = renderComponent(type, props, tree);
        node = result.node;
        tree = result.tree;
        depth += 1;
        continue;
      }
      if (type === Fragment) {
        node = props.children;
        depth += 1;
        continue;
      }
      const wrapper = componentWrappers.get(type);
      if (wrapper === "memo") {
        // There is no mounted previous tree on the server, so comparators never
        // run. Keep the ref while resolving each inner wrapper's default props.
        const innerType = type.type;
        node = {
          "$$typeof": ELEMENT_TAG, type: innerType, key: node.key, ref: node.ref,
          props: resolveDefaultProps(innerType, props)
        };
        depth += 1;
        continue;
      }
      if (wrapper === "forward_ref") {
        const result = renderComponent(type.render, props, tree, node.ref, true);
        node = result.node;
        tree = result.tree;
        depth += 1;
        continue;
      }
      const contextType = contextTypes.get(type);
      if (contextType !== undefined) {
        if (contextType.provider) {
          contextStack.push({ context: contextType.context, value: props.value });
          try {
            return renderNode(props.children, depth + 1, stats, tree);
          } finally {
            contextStack.pop();
          }
        }
        const render = props.children;
        if (typeof render !== "function") {
          throw new TypeError("A context Consumer requires a function child");
        }
        node = render(readContext(contextType.context));
        depth += 1;
        continue;
      }
      break;
    }
    if (typeof node === "string" || typeof node === "number") {
      const text = escapeHtml(node);
      if (text.length === 0) {
        return "";
      }
      // Hydration needs a boundary between distinct adjacent text nodes.
      // Empty children and component/fragment wrappers leave this state intact.
      const separator = stats.lastText ? "<!-- -->" : "";
      stats.lastText = true;
      return separator + text;
    }
    if (typeof node === "boolean" || typeof node === "function" ||
        typeof node === "symbol" || typeof node === "bigint") {
      return "";
    }
    if (Array.isArray(node)) {
      let out = "";
      // Rendering captures the array's length, unlike Children.map's live walk.
      const length = node.length;
      for (let i = 0; i < length; i++) {
        out += renderNode(node[i], depth + 1, stats, childTree(tree, length, i));
      }
      return out;
    }
    if (typeof node === "object") {
      const iteratorMethod = node[Symbol.iterator] || node["@@iterator"];
      if (typeof iteratorMethod === "function") {
        const iterator = iteratorMethod.call(node);
        const children = [];
        // Complete iteration before rendering any yielded component. An
        // iteration error must not run children from a partially read stream.
        while (true) {
          const step = iterator.next();
          if (step.done) {
            break;
          }
          children.push(step.value);
        }
        node = children;
        continue;
      }
    }
    throw new TypeError("Objects are not valid as a React SSR child");
  }
  if (typeof type !== "string" || !isValidTagOrAttrName(type)) {
    throw new TypeError("Invalid React SSR element tag name");
  }
  stats.elementCount += 1;
  const tag = type;
  const customElement = isCustomSsrElement(tag, props);
  // An opening host tag separates the parent's text from its own child stream.
  stats.lastText = false;
  let attrs = "";
  let dangerousHtml = null;
  let children;
  let textareaValue;
  let textareaDefaultValue;
  let inputValue;
  let inputDefaultValue;
  let inputChecked;
  let inputDefaultChecked;
  let optionValue;
  let optionSelected;
  const keys = Object.keys(props);
  for (let i = 0; i < keys.length; i++) {
    const rawKey = keys[i];
    const val = props[rawKey];
    if (tag === "input") {
      if ((rawKey === "children" || rawKey === "dangerouslySetInnerHTML") &&
          val !== null && val !== undefined) {
        throw new TypeError("Void HTML tag <input> must not have children or set dangerouslySetInnerHTML");
      }
      if (rawKey === "value") {
        inputValue = val;
        continue;
      }
      if (rawKey === "defaultValue") {
        inputDefaultValue = val;
        continue;
      }
      if (rawKey === "checked") {
        inputChecked = val;
        continue;
      }
      if (rawKey === "defaultChecked") {
        inputDefaultChecked = val;
        continue;
      }
    }
    if (tag === "select" && (rawKey === "value" || rawKey === "defaultValue")) {
      continue;
    }
    if (tag === "option") {
      if (rawKey === "selected") {
        optionSelected = val;
        continue;
      }
      if (rawKey === "value") {
        optionValue = val;
      }
    }
    if (rawKey === "children") {
      children = val;
      continue;
    }
    if (rawKey === "key" || rawKey === "ref" || rawKey === "__source" || rawKey === "__self") {
      continue;
    }
    if (tag === "textarea" && rawKey === "value") {
      textareaValue = val;
      continue;
    }
    if (tag === "textarea" && rawKey === "defaultValue") {
      textareaDefaultValue = val;
      continue;
    }
    if (rawKey === "dangerouslySetInnerHTML") {
      if (val !== null && val !== undefined) {
        if (tag === "textarea") {
          throw new Error("textarea must not use dangerouslySetInnerHTML");
        }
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
    attrs += renderAttribute(rawKey, val, customElement);
  }
  if (tag === "input") {
    // Controlled false, zero and empty-string values override defaults.
    // React writes checked and value after the other input attributes.
    attrs += renderAttribute("checked",
      inputChecked != null ? inputChecked : inputDefaultChecked, false);
    attrs += renderAttribute("value",
      inputValue != null ? inputValue : inputDefaultValue, false);
  } else if (tag === "option" &&
      isSelectedOption(optionValue, optionSelected, children, stats.selectedValue)) {
    attrs += " selected=\"\"";
  }
  if (tag === "textarea") {
    let value = textareaValue === null || textareaValue === undefined
      ? textareaDefaultValue : textareaValue;
    if (children !== null && children !== undefined) {
      if (value !== null && value !== undefined) {
        throw new Error("textarea must not combine value or defaultValue with children");
      }
      if (Array.isArray(children)) {
        if (children.length > 1) {
          throw new Error("textarea may have at most one child");
        }
        children = children[0];
      }
      value = children === null || children === undefined ? children : "" + children;
    }
    // A textarea has one RCDATA value, not a generic child-node stream:
    // comment separators would become visible text in the HTML parser.
    const leadingNewline = typeof value === "string" && value.charAt(0) === "\n"
      ? "\n" : "";
    const text = value === null || value === undefined ? "" : escapeHtml("" + value);
    return "<" + tag + attrs + ">" + leadingNewline + text + "</" + tag + ">";
  }
  const isVoid = hasAttributeKind(VOID_TAGS, tag);
  if (isVoid) {
    if (children !== undefined && children !== null) {
      throw new TypeError("Void HTML tag <" + tag + "> must not have children");
    }
    if (dangerousHtml !== null) {
      throw new TypeError("Void HTML tag <" + tag + "> must not set dangerouslySetInnerHTML");
    }
    return "<" + tag + attrs + "/>";
  }
  if (dangerousHtml !== null && children !== undefined && children !== null) {
    throw new TypeError("Cannot set both children and dangerouslySetInnerHTML");
  }
  const childSelectedValue = selectedValueForChildren(tag, props, stats.selectedValue);
  if (dangerousHtml !== null) {
    const leadingNewline = (tag === "pre" || tag === "listing") &&
      dangerousHtml.charAt(0) === "\n" ? "\n" : "";
    return "<" + tag + attrs + ">" + leadingNewline + dangerousHtml + "</" + tag + ">";
  }
  const previousSelectedValue = stats.selectedValue;
  stats.selectedValue = childSelectedValue;
  let inner;
  try {
    inner = renderNode(children, depth + 1, stats, tree);
  } finally {
    // Nested selects, thrown components and subsequent siblings must never
    // inherit a selection from a completed or failed subtree.
    stats.selectedValue = previousSelectedValue;
  }
  if ((tag === "pre" || tag === "listing") &&
      typeof children === "string" && children.charAt(0) === "\n") {
    inner = "\n" + inner;
  }
  // Closing tags also separate this subtree from the parent's next text node.
  stats.lastText = false;
  return "<" + tag + attrs + ">" + inner + "</" + tag + ">";
}

export function __frankenRenderSsrEntry(entryNamespace) {
  const previousComponent = currentComponent;
  const previousContexts = contextStack;
  const previousLegacyContext = legacyContext;
  currentComponent = null;
  contextStack = [];
  legacyContext = emptyContext;
  try {
    let target;
    let rootKind;
    if (entryNamespace !== null && entryNamespace !== undefined && entryNamespace.default !== undefined) {
      if (isComponentType(entryNamespace.default)) {
        rootKind = "function_component";
        target = jsx(entryNamespace.default, {});
      } else if (isValidElement(entryNamespace.default)) {
        rootKind = "element";
        target = entryNamespace.default;
      } else {
        rootKind = "primitive";
        target = entryNamespace.default;
      }
    } else if (entryNamespace !== null && entryNamespace !== undefined && isComponentType(entryNamespace.render)) {
      rootKind = "named_render";
      target = jsx(entryNamespace.render, {});
    } else if (entryNamespace !== null && entryNamespace !== undefined && isComponentType(entryNamespace.App)) {
      rootKind = "named_app";
      target = jsx(entryNamespace.App, {});
    } else {
      throw new TypeError("SSR entry must export a default React element/component or a named render/App function");
    }
    const stats = { elementCount: 0, lastText: false, selectedValue: null };
    const html = renderNode(target, 0, stats, { bits: 0, width: 0, suffix: "" });
    return JSON.stringify({
      root_kind: rootKind,
      html: html,
      element_count: stats.elementCount
    });
  } finally {
    currentComponent = previousComponent;
    contextStack = previousContexts;
    legacyContext = previousLegacyContext;
  }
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
  Component: Component,
  PureComponent: PureComponent,
  createRef: createRef,
  forwardRef: forwardRef,
  memo: memo,
  createContext: createContext,
  useContext: useContext,
  useId: useId,
  useState: useState,
  useReducer: useReducer,
  useMemo: useMemo,
  useCallback: useCallback,
  useRef: useRef,
  useEffect: useEffect,
  useLayoutEffect: useLayoutEffect,
  useInsertionEffect: useInsertionEffect,
  useImperativeHandle: useImperativeHandle,
  useDebugValue: useDebugValue,
  useSyncExternalStore: useSyncExternalStore,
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
export const Component = __rt.Component;
export const PureComponent = __rt.PureComponent;
export const createRef = __rt.createRef;
export const forwardRef = __rt.forwardRef;
export const memo = __rt.memo;
export const createContext = __rt.createContext;
export const useContext = __rt.useContext;
export const useId = __rt.useId;
export const useState = __rt.useState;
export const useReducer = __rt.useReducer;
export const useMemo = __rt.useMemo;
export const useCallback = __rt.useCallback;
export const useRef = __rt.useRef;
export const useEffect = __rt.useEffect;
export const useLayoutEffect = __rt.useLayoutEffect;
export const useInsertionEffect = __rt.useInsertionEffect;
export const useImperativeHandle = __rt.useImperativeHandle;
export const useDebugValue = __rt.useDebugValue;
export const useSyncExternalStore = __rt.useSyncExternalStore;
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
                    .with_typed_hostcall_annotations(module.typed_hostcall_annotations.clone())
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

    let installed = ExecutionModuleResolver::new_replayable(
        &resolved_entry.module.record.id,
        Arc::new(resolver),
        policy.as_ref().clone(),
    );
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

fn hydration_element_factory(client: &ReactClientBuild) -> Option<(String, &'static str)> {
    let providers = [
        ("react", "createElement"),
        ("react/jsx-runtime", "jsx"),
        ("react/jsx-dev-runtime", "jsxDEV"),
    ];
    for (specifier, export) in providers {
        if client.import_map.contains_key(specifier) {
            return Some((specifier.to_string(), export));
        }
    }
    // Prefer the entry's own runtime over a different copy used by a nested
    // package. Captured modules are stored by path, not by dependency depth.
    let modules: BTreeMap<_, _> = client
        .modules
        .iter()
        .map(|module| (module.asset_path.as_str(), module))
        .collect();
    let mut pending = VecDeque::from([client.entry_asset.as_str()]);
    let mut visited = BTreeSet::new();
    while let Some(asset) = pending.pop_front() {
        if !visited.insert(asset) {
            continue;
        }
        let Some(module) = modules.get(asset) else {
            continue;
        };
        for (specifier, export) in providers {
            if let Some(dependency) = module
                .dependencies
                .iter()
                .find(|dependency| dependency.specifier == specifier && !dependency.external)
            {
                return Some((format!("./{}", dependency.target), export));
            }
        }
        for dependency in &module.dependencies {
            if !dependency.external {
                pending.push_back(dependency.target.as_str());
            }
        }
    }
    None
}

/// The bootstrap and the embedded data must agree on every field known
/// before publication. The final hydration hash also covers the bootstrap
/// itself, so only the index can embed it and bind it to the container.
fn hydration_metadata(client: &ReactClientBuild, ssr: &ReactSsrBuild) -> serde_json::Value {
    serde_json::json!({
        "schema_version": REACT_HYDRATION_BUILD_SCHEMA_VERSION,
        "container_id": HYDRATION_CONTAINER_ID,
        "entry_asset": client.entry_asset,
        "bootstrap_asset": HYDRATION_BOOTSTRAP_ASSET,
        "client_graph_hash": client.graph_hash.to_hex(),
        "ssr_graph_hash": ssr.graph_hash.to_hex(),
        "html_hash": ssr.html_hash.to_hex(),
        "rendered_root_kind": ssr.rendered_root_kind,
        "rendered_element_count": ssr.rendered_element_count,
    })
}

fn generate_hydration_bootstrap(
    client: &ReactClientBuild,
    ssr: &ReactSsrBuild,
) -> BuildResult<String> {
    let entry_literal = js_string(&format!("./{}", client.entry_asset))?;
    let metadata = hydration_metadata(client, ssr);
    let has_react_dom_client = client.import_map.contains_key("react-dom/client");
    let element_factory = hydration_element_factory(client);
    let mut code = String::new();
    code.push_str(&format!("import * as entryModule from {entry_literal};\n"));
    if has_react_dom_client {
        code.push_str("import { hydrateRoot } from \"react-dom/client\";\n");
    }
    if let Some((specifier, export)) = &element_factory {
        let binding = if *export == "createElement" {
            "createElement".to_string()
        } else {
            format!("{export} as createElement")
        };
        code.push_str(&format!(
            "import {{ {binding} }} from {};\n",
            js_string(specifier)?
        ));
    }
    code.push_str(&format!("const EXPECTED_HANDOFF = {metadata};\n"));
    code.push_str(
        r#"export const HYDRATION_CONTAINER_ID = EXPECTED_HANDOFF.container_id;
export const EXPECTED_CLIENT_GRAPH_HASH = EXPECTED_HANDOFF.client_graph_hash;
export const EXPECTED_SSR_GRAPH_HASH = EXPECTED_HANDOFF.ssr_graph_hash;
export const EXPECTED_HTML_HASH = EXPECTED_HANDOFF.html_hash;
const SSR_ROOT_KIND = EXPECTED_HANDOFF.rendered_root_kind;
export function readHydrationPayload(doc) {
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
  if (!payload || typeof attrHash !== "string" ||
      attrHash !== payload.hydration_hash || !/^[0-9a-f]{64}$/.test(attrHash)) {
    throw new Error("Hydration container hash mismatch: DOM does not match manifest");
  }
  if (
    payload.client_graph_hash !== EXPECTED_CLIENT_GRAPH_HASH ||
    payload.ssr_graph_hash !== EXPECTED_SSR_GRAPH_HASH ||
    payload.html_hash !== EXPECTED_HTML_HASH
  ) {
    throw new Error("Hydration payload graph hashes do not match client bootstrap");
  }
  if (
    payload.schema_version !== EXPECTED_HANDOFF.schema_version ||
    payload.container_id !== HYDRATION_CONTAINER_ID ||
    payload.entry_asset !== EXPECTED_HANDOFF.entry_asset ||
    payload.bootstrap_asset !== EXPECTED_HANDOFF.bootstrap_asset ||
    payload.rendered_root_kind !== SSR_ROOT_KIND ||
    payload.rendered_element_count !== EXPECTED_HANDOFF.rendered_element_count
  ) {
    throw new Error("Hydration payload metadata does not match client bootstrap");
  }
  return { container: container, payload: payload, entry: entryModule };
}
"#,
    );
    if has_react_dom_client {
        if element_factory.is_some() {
            code.push_str(
                r#"export function hydrateApplication(doc) {
  const handoff = readHydrationPayload(doc);
  const exported = SSR_ROOT_KIND === "named_render" ? handoff.entry.render :
    (SSR_ROOT_KIND === "named_app" ? handoff.entry.App : handoff.entry.default);
  const isComponent = SSR_ROOT_KIND === "function_component" || SSR_ROOT_KIND === "named_render" || SSR_ROOT_KIND === "named_app";
  const rootElement = isComponent ? createElement(exported, {}) : exported;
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
  const exported = SSR_ROOT_KIND === "named_render" ? handoff.entry.render :
    (SSR_ROOT_KIND === "named_app" ? handoff.entry.App : handoff.entry.default);
  const isComponent = SSR_ROOT_KIND === "function_component" || SSR_ROOT_KIND === "named_render" || SSR_ROOT_KIND === "named_app";
  if (isComponent && typeof exported !== "function") {
    throw new Error("Wrapped component hydration requires an explicit or captured React element factory");
  }
  if (isComponent && exported.prototype && exported.prototype.isReactComponent) {
    throw new Error("Class component hydration requires an explicit or captured React element factory");
  }
  const rootElement = isComponent ? exported({}) : exported;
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
    let mut metadata = hydration_metadata(client, ssr);
    metadata["hydration_hash"] = hydration_hash.to_hex().into();
    let payload = serde_json::to_string(&metadata).map_err(serialization_error)?;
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
    package_inputs: &[ReactClientPackageInput],
    supporting_assets: &[ReactClientSupportingAsset],
) -> BuildResult<ContentHash> {
    let identity = if !supporting_assets.is_empty() {
        serde_json::to_vec(&(
            REACT_CLIENT_BUILD_SCHEMA_VERSION,
            entry,
            config_hash,
            externals,
            modules,
            package_inputs,
            supporting_assets,
        ))
    } else if package_inputs.is_empty() {
        serde_json::to_vec(&(
            REACT_CLIENT_BUILD_SCHEMA_VERSION,
            entry,
            config_hash,
            externals,
            modules,
        ))
    } else {
        serde_json::to_vec(&(
            REACT_CLIENT_BUILD_SCHEMA_VERSION,
            entry,
            config_hash,
            externals,
            modules,
            package_inputs,
        ))
    };
    identity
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
    let canonical = confined_input_file(path, root)?;
    // Check the canonical name before classifying extensions. Declarations
    // include .d.cts and mixed-case suffixes that are not runtime formats.
    if is_typescript_declaration_path(&canonical) {
        return Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-FORMAT",
            "module selects a declaration file instead of runtime code",
        ));
    }
    let _ = source_language(&canonical)?;
    Ok(canonical)
}

fn confined_input_file(path: &Path, root: &Path) -> BuildResult<PathBuf> {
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
        Some("js" | "jsx" | "mjs" | "cjs") => Ok(Some(ReactInputLanguage::Jsx)),
        Some("json") => Ok(None),
        _ => Err(ReactClientBuildError::new(
            "FE-REACT-BUILD-FORMAT",
            format!(
                "{}: client builds accept ESM JS/JSX/TS/TSX, strict CommonJS JavaScript, and JSON dependencies; other non-code assets are unsupported",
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
    let mut matches = BTreeSet::new();
    if let Some(extension) = candidate.extension() {
        // TypeScript ESM sources commonly name the extension that will be
        // emitted. An existing explicit path always wins, including an
        // unusable directory or dangling symlink. Never replace an I/O error.
        match candidate.symlink_metadata() {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return confined_file(&candidate, root),
        }
        let alternatives: &[&str] = match (
            referrer.extension().and_then(|value| value.to_str()),
            extension.to_str(),
        ) {
            (Some("ts" | "tsx" | "mts"), Some("js" | "jsx")) => &["ts", "tsx"],
            (Some("ts" | "tsx" | "mts"), Some("mjs")) => &["mts"],
            _ => &[],
        };
        for extension in alternatives {
            let path = candidate.with_extension(extension);
            if path.is_file() {
                let canonical = confined_input_file(&path, root)?;
                // A declaration is not a candidate for an emitted JS path.
                if !is_typescript_declaration_path(&canonical) {
                    let _ = source_language(&canonical)?;
                    matches.insert(canonical);
                }
            }
        }
    } else {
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

fn commonjs_factory_path(name: &str) -> String {
    format!(
        "modules/{}.cjs.mjs",
        ContentHash::compute(name.as_bytes()).to_hex()
    )
}

fn relative_asset_url(asset: &str) -> String {
    format!(
        "./{}",
        asset.strip_prefix("modules/").expect("module asset prefix")
    )
}

fn commonjs_environment(config: &ReactClientBuildConfig) -> &'static str {
    match config.compile.lowering_config.build_mode {
        crate::react_jsx_lowering::BuildMode::Production => "production",
        crate::react_jsx_lowering::BuildMode::Development => "development",
    }
}

fn commonjs_source_map(
    source: &str,
    generated: &str,
    name: &str,
    asset: &str,
    extra_body_lines: usize,
) -> BuildResult<String> {
    let marker = crate::react_commonjs::COMMONJS_SOURCE_MARKER;
    let start = generated.find(marker).ok_or_else(invalid_map)? + marker.len();
    let first_line = line_offsets(&generated[..start]).len() - 1 + extra_body_lines;
    let mut mappings = ";".repeat(first_line);
    // The original body is contiguous and unindented in the factory. A BOM
    // is removed before parsing; hashbang-to-comment replacement keeps columns.
    let first_column = i64::from(source.starts_with('\u{feff}') && extra_body_lines == 0);
    mappings.push_str(&encode_vlq(&[0, 0, 0, first_column]));
    let mut previous_column = first_column;
    for offset in line_offsets(source).into_iter().skip(1) {
        if offset == source.len() {
            break;
        }
        mappings.push(';');
        mappings.push_str(&encode_vlq(&[0, 0, 1, -previous_column]));
        previous_column = 0;
    }
    serde_json::to_string(&serde_json::json!({
        "version": 3,
        "file": asset.strip_prefix("modules/").unwrap_or(asset),
        "sources": [name], "sourcesContent": [source], "names": [], "mappings": mappings,
    }))
    .map_err(serialization_error)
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
        if !matches!(callee.as_ref(), Expression::Identifier(identifier) if identifier == "import")
            || !matches!(arguments.first(), Some(Expression::StringLiteral(_)))
        {
            continue;
        }
        let request = bounded_import_request(arguments, name)?;
        if !expected.contains_key(&request) {
            continue;
        }
        let (specifier, attributes) = request.clone();
        *observed.entry(request).or_insert(0usize) += 1;
        let span = dynamic_import_argument_span(text, !attributes.is_empty())?;
        imports.push(SourceImport {
            specifier,
            span: range.start + span.start..range.start + span.end,
            declaration: None,
            attributes,
            json_exports_valid: true,
        });
    }
    if observed != expected {
        return Err(invalid_span());
    }
    Ok(imports)
}

/// Only erase options that consist entirely of literal data properties.
/// Computed keys, spread, accessors, and value expressions can run guest code.
fn bounded_import_request(
    arguments: &[Expression],
    name: &str,
) -> BuildResult<(String, ImportAttributes)> {
    fn literal_property<'a>(expression: &'a Expression, key: &str) -> Option<&'a Expression> {
        let Expression::ObjectLiteral(properties) = expression else {
            return None;
        };
        let [property] = properties.as_slice() else {
            return None;
        };
        if property.computed
            || property.shorthand
            || property.kind != crate::ast::ObjectPropertyKind::Data
        {
            return None;
        }
        let property_key = match &property.key {
            Expression::Identifier(name) => name.as_str(),
            Expression::StringLiteral(name) => name.as_str()?,
            _ => return None,
        };
        (property_key == key).then_some(&property.value)
    }

    let invalid = || {
        ReactClientBuildError::new(
            "FE-REACT-BUILD-DYNAMIC",
            format!(
                "{name}: import() requires a string literal with optional literal JSON import attributes"
            ),
        )
    };
    let [Expression::StringLiteral(specifier), options @ ..] = arguments else {
        return Err(invalid());
    };
    let specifier = specifier.as_str().ok_or_else(|| {
        ReactClientBuildError::new(
            "FE-REACT-BUILD-SPECIFIER",
            format!("{name}: module specifier is not valid UTF-8"),
        )
    })?;
    let attributes = match options {
        [] => ImportAttributes::default(),
        [options] => {
            let Some(Expression::StringLiteral(kind)) = literal_property(options, "with")
                .and_then(|attributes| literal_property(attributes, "type"))
            else {
                return Err(invalid());
            };
            let kind = kind.as_str().ok_or_else(invalid)?;
            ImportAttributes::new(BTreeMap::from([("type".to_string(), kind.to_string())]))
                .map_err(|error| {
                    ReactClientBuildError::new(
                        "FE-REACT-BUILD-ATTRIBUTES",
                        format!("{name}: {error}"),
                    )
                })?
        }
        _ => return Err(invalid()),
    };
    Ok((specifier.to_string(), attributes))
}

fn collect_bounded_imports(
    value: &serde_json::Value,
    name: &str,
    imports: &mut BTreeMap<(String, ImportAttributes), usize>,
) -> BuildResult<()> {
    match value {
        serde_json::Value::Object(fields) => {
            if let Some(call) = fields.get("Call")
                && call
                    .pointer("/callee/Identifier")
                    .and_then(serde_json::Value::as_str)
                    == Some("import")
            {
                let arguments = call.get("arguments").ok_or_else(invalid_span)?;
                let arguments =
                    Vec::<Expression>::deserialize(arguments).map_err(serialization_error)?;
                *imports
                    .entry(bounded_import_request(&arguments, name)?)
                    .or_insert(0) += 1;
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

/// For a typed JSON edge, consume the validated options as the output asset
/// is JavaScript. For ordinary imports replace only the specifier literal.
fn dynamic_import_argument_span(
    source: &str,
    consume_options: bool,
) -> BuildResult<std::ops::Range<usize>> {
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
    if consume_options {
        let call_body = source.strip_suffix(')').ok_or_else(invalid_span)?;
        return Ok(cursor + 1..call_body.len());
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
/// the full AST after dynamic edits against the permitted specifier substitutions
/// and consumption of validated JSON attributes, ignoring moved source positions.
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
                // The resolved JSON asset is a default-only JavaScript module.
                if let Some(arguments) = call["arguments"].as_array_mut() {
                    arguments.truncate(1);
                }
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

fn remap_typed_hostcall_annotations(
    annotations: Option<Vec<TypedHostcallAnnotation>>,
    source: &str,
    edits: &[SourceEdit],
) -> BuildResult<Option<Vec<TypedHostcallAnnotation>>> {
    let Some(mut annotations) = annotations else {
        return Ok(None);
    };
    let invalid = || {
        ReactClientBuildError::new(
            "FE-REACT-BUILD-TYPED-HOSTCALL",
            "module edits cannot preserve an exact typed hostcall source site",
        )
    };
    // Cumulative edit sizes let each source boundary use a binary search.
    // An import inside an outer call changes that call's end as well as the
    // positions of later calls, without consuming or reordering annotations.
    let mut prefix_sizes = vec![(0usize, 0usize)];
    let mut previous_end = 0;
    for edit in edits {
        if edit.start < previous_end || edit.end < edit.start || edit.end > source.len() {
            return Err(invalid());
        }
        let (removed, inserted) = *prefix_sizes.last().expect("initial edit prefix");
        prefix_sizes.push((
            removed
                .checked_add(edit.end - edit.start)
                .ok_or_else(invalid)?,
            inserted
                .checked_add(edit.replacement.len())
                .ok_or_else(invalid)?,
        ));
        previous_end = edit.end;
    }
    let remap = |offset: usize, is_end: bool| -> BuildResult<u64> {
        let count = edits.partition_point(|edit| {
            edit.end < offset || (edit.end == offset && (edit.start < edit.end || !is_end))
        });
        if edits
            .get(count)
            .is_some_and(|edit| edit.start < offset && offset < edit.end)
        {
            return Err(invalid());
        }
        let (removed, inserted) = prefix_sizes[count];
        let remapped = offset
            .checked_sub(removed)
            .and_then(|offset| offset.checked_add(inserted))
            .ok_or_else(invalid)?;
        u64::try_from(remapped).map_err(|_| invalid())
    };
    for annotation in &mut annotations {
        let start = usize::try_from(annotation.start_offset).map_err(|_| invalid())?;
        let end = usize::try_from(annotation.end_offset).map_err(|_| invalid())?;
        let callee_end = start.checked_add("hostcall".len()).ok_or_else(invalid)?;
        if callee_end >= end
            || source.get(start..callee_end) != Some("hostcall")
            || source.get(start..end).is_none()
        {
            return Err(invalid());
        }
        let next_edit = edits.partition_point(|edit| edit.end <= start);
        if edits
            .get(next_edit)
            .is_some_and(|edit| edit.start < callee_end)
        {
            return Err(invalid());
        }
        annotation.start_offset = remap(start, false)?;
        annotation.end_offset = remap(end, true)?;
    }
    Ok(Some(annotations))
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
    fn client_commonjs_selects_mode_and_require_conditions_without_eager_dependencies() {
        let (_directory, mut config) = fixture(&[
            (
                "app.mjs",
                "import runtime, { answer } from 'runtime'; export { runtime, answer };",
            ),
            (
                "node_modules/runtime/package.json",
                r##"{"type":"commonjs","exports":"./index.cjs","imports":{"#implementation":{"import":"./wrong.mjs","require":"./actual.cjs"}}}"##,
            ),
            (
                "node_modules/runtime/index.cjs",
                "'use strict'; if (process.env.NODE_ENV === 'production') module.exports = require('#implementation'); else module.exports = require('./absent-development.cjs');",
            ),
            (
                "node_modules/runtime/actual.cjs",
                "'use strict'; exports.answer = 42;",
            ),
            (
                "node_modules/runtime/wrong.mjs",
                "throw new Error('import condition must not be selected by require');",
            ),
        ]);
        config.compile.generate_source_maps = true;
        let build = build_react_client(&config).expect("strict installed CommonJS runtime");
        assert_eq!(build.modules.len(), 3);
        assert_eq!(build.supporting_assets.len(), 2);
        assert!(build.import_map.is_empty());
        let facade = build
            .modules
            .iter()
            .find(|module| module.source_path.ends_with("index.cjs"))
            .unwrap();
        assert!(
            facade.code.contains(" as answer"),
            "reexported names reach the ESM facade"
        );
        assert!(
            facade
                .dependencies
                .iter()
                .any(|dependency| dependency.specifier == "#implementation"
                    && dependency.target == asset_path("node_modules/runtime/actual.cjs"))
        );
        for factory in &build.supporting_assets {
            assert!(factory.code.contains("export function __require()"));
            let map: serde_json::Value =
                serde_json::from_str(factory.source_map.as_ref().unwrap()).unwrap();
            assert_eq!(map["sources"][0], factory.source_path);
        }
        build.verify_integrity().unwrap();
        assert_eq!(build, build_react_client(&config).unwrap());
        config.compile.lowering_config.build_mode =
            crate::react_jsx_lowering::BuildMode::Development;
        assert!(
            build_react_client(&config)
                .unwrap_err()
                .message
                .contains("absent-development")
        );
    }

    #[test]
    fn client_commonjs_cycles_and_json_imports_share_one_factory_per_source() {
        let (_directory, config) = fixture(&[
            (
                "app.mjs",
                "import a from './a.cjs'; import data from './data.json' with {type:'json'}; export {a, data};",
            ),
            (
                "a.cjs",
                "'use strict'; exports.name = 'a'; exports.peer = require('./b.cjs'); exports.data = require('./data.json');",
            ),
            (
                "b.cjs",
                "'use strict'; exports.name = 'b'; exports.peer = require('./a.cjs');",
            ),
            ("data.json", r#"{"__proto__":{"safe":true},"count":42}"#),
        ]);
        let build = build_react_client(&config).expect("cyclic strict providers and shared JSON");
        assert_eq!(build.modules.len(), 4);
        assert_eq!(build.supporting_assets.len(), 3);
        let a = build
            .supporting_assets
            .iter()
            .find(|asset| asset.source_path == "a.cjs")
            .unwrap();
        let b = build
            .supporting_assets
            .iter()
            .find(|asset| asset.source_path == "b.cjs")
            .unwrap();
        let json = build
            .supporting_assets
            .iter()
            .find(|asset| asset.source_path == "data.json")
            .unwrap();
        assert!(a.code.contains(&relative_asset_url(&b.asset_path)));
        assert!(b.code.contains(&relative_asset_url(&a.asset_path)));
        assert!(a.code.contains(&relative_asset_url(&json.asset_path)));
        assert!(
            json.code.contains("[\"__proto__\"]"),
            "JSON data does not become a prototype setter"
        );
        assert!(
            build
                .modules
                .iter()
                .find(|module| module.source_path == "data.json")
                .unwrap()
                .code
                .contains(&relative_asset_url(&json.asset_path))
        );
        build.verify_integrity().unwrap();
    }

    #[test]
    fn client_commonjs_factories_obey_limits_and_cannot_disappear_from_a_verified_build() {
        let (_directory, mut config) = fixture(&[
            ("app.mjs", "export {default} from './value.cjs';"),
            ("value.cjs", "'use strict'; module.exports = 42;"),
        ]);
        config.max_modules = 3;
        let build = build_react_client(&config).unwrap();
        config.max_modules = 2;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        config.max_modules = 3;
        let output: usize = build
            .modules
            .iter()
            .map(|module| module.code.len())
            .sum::<usize>()
            + build
                .supporting_assets
                .iter()
                .map(|asset| asset.code.len())
                .sum::<usize>();
        config.max_output_bytes = output;
        build_react_client(&config).expect("exact code-byte budget");
        config.max_output_bytes -= 1;
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        let mut missing = build.clone();
        missing.supporting_assets.clear();
        missing.graph_hash = graph_identity_hash(
            &missing.entry_asset,
            missing.config_hash,
            &missing.import_map,
            &missing.modules,
            &missing.package_inputs,
            &missing.supporting_assets,
        )
        .unwrap();
        assert!(
            missing.verify_integrity().is_err(),
            "even rehashed graphs cannot omit a required factory"
        );
        let mut tampered = build;
        tampered.supporting_assets[0]
            .code
            .push_str("\nthrow new Error('tampered');");
        assert!(tampered.verify_integrity().is_err());
    }

    #[test]
    fn client_commonjs_refuses_dynamic_loading_sloppy_source_and_sync_esm() {
        for (source, code) in [
            ("module.exports = 1;", "FE-REACT-BUILD-COMMONJS"),
            (
                "'use strict'; const name = './value.cjs'; module.exports = require(name);",
                "FE-REACT-BUILD-COMMONJS",
            ),
            (
                "'use strict'; module.exports = require('./esm.mjs');",
                "FE-REACT-BUILD-COMMONJS",
            ),
            (
                "'use strict'; module.exports = require('node:fs');",
                "FE-REACT-BUILD-SPECIFIER",
            ),
        ] {
            let (_directory, config) = fixture(&[
                ("app.mjs", "export {default} from './entry.cjs';"),
                ("entry.cjs", source),
                ("esm.mjs", "export const value = 1;"),
            ]);
            assert_eq!(
                build_react_client(&config).unwrap_err().code,
                code,
                "{source}"
            );
        }
    }

    #[test]
    fn client_commonjs_format_does_not_depend_on_import_discovery_order() {
        for source in [
            "import './side.js'; import './entry.cjs';",
            "import './entry.cjs'; import './side.js';",
        ] {
            let (_directory, config) = fixture(&[
                ("app.mjs", source),
                ("side.js", "'use strict'; globalThis.side = true;"),
                ("entry.cjs", "'use strict'; require('./side.js');"),
            ]);
            assert!(
                build_react_client(&config)
                    .unwrap_err()
                    .message
                    .contains("synchronous require of ES module")
            );
        }
    }

    #[test]
    fn client_local_esm_and_tsx_keep_compiler_semantics_in_commonjs_scopes() {
        let (_directory, mut config) = fixture(&[
            ("app.tsx", "export const app = <div>Hello</div>;"),
            ("package.json", r#"{"type":"commonjs"}"#),
        ]);
        config.externals.insert(
            "react/jsx-runtime".to_string(),
            "https://example.test/jsx-runtime.mjs".to_string(),
        );
        let build = build_react_client(&config).expect("local TSX is an ESM compiler input");
        assert!(build.supporting_assets.is_empty());

        let (_directory, config) = fixture(&[
            (
                "app.js",
                "import { value } from './value.js'; import side from './side.cjs'; export { value, side };",
            ),
            ("package.json", r#"{"type":"commonjs"}"#),
            ("value.js", "export const value = 42;"),
            (
                "side.cjs",
                "'use strict'; require('./effect.js'); module.exports = true;",
            ),
            ("effect.js", "'use strict'; globalThis.effect = true;"),
        ]);
        let build = build_react_client(&config).expect("local syntax and explicit scopes coexist");
        assert_eq!(build.supporting_assets.len(), 2);
        assert!(
            build
                .supporting_assets
                .iter()
                .any(|asset| asset.source_path == "effect.js")
        );
        assert!(
            !build
                .supporting_assets
                .iter()
                .any(|asset| asset.source_path == "value.js")
        );
    }

    #[test]
    fn client_commonjs_bare_requires_capture_the_same_files_as_node() {
        let (_directory, config) = fixture(&[
            ("app.mjs", "export { default } from './nested/entry.cjs';"),
            (
                "nested/entry.cjs",
                "'use strict'; module.exports = [require('flat'), require('choice'), require('choice/'), require('partial/data'), require('escaped/a%20b'), require('mapped')];",
            ),
            ("node_modules/flat.json", "1"),
            (
                "node_modules/choice.js",
                "'use strict'; module.exports = 2;",
            ),
            ("node_modules/choice/package.json", r#"{"main":"main.cjs"}"#),
            (
                "node_modules/choice/main.cjs",
                "'use strict'; module.exports = 3;",
            ),
            ("nested/node_modules/partial/package.json", "{}"),
            ("node_modules/partial/data.json", "4"),
            ("node_modules/escaped/a%20b.json", "5"),
            ("node_modules/escaped/a b.json", "0"),
            (
                "node_modules/mapped.js",
                "'use strict'; throw 'exports precedes legacy file';",
            ),
            (
                "node_modules/mapped/package.json",
                r#"{"exports":{"require":"./entry.cjs"}}"#,
            ),
            (
                "node_modules/mapped/entry.cjs",
                "'use strict'; module.exports = 6;",
            ),
        ]);
        let build = build_react_client(&config).expect("capture legacy bare CommonJS dependencies");
        let entry = build
            .modules
            .iter()
            .find(|m| m.source_path == "nested/entry.cjs")
            .unwrap();
        for (request, selected) in [
            ("flat", "node_modules/flat.json"),
            ("choice", "node_modules/choice.js"),
            ("choice/", "node_modules/choice/main.cjs"),
            ("partial/data", "node_modules/partial/data.json"),
            ("escaped/a%20b", "node_modules/escaped/a%20b.json"),
            ("mapped", "node_modules/mapped/entry.cjs"),
        ] {
            assert!(
                entry
                    .dependencies
                    .iter()
                    .any(|d| d.specifier == request && d.target == asset_path(selected)),
                "{request}: expected {selected}"
            );
        }
    }

    #[test]
    fn client_commonjs_imports_map_external_targets_require_exact_subpaths() {
        for (request, exact) in [
            ("#exact", true),
            ("#extension", false),
            ("#directory", false),
        ] {
            let entry = format!("'use strict'; module.exports = require('{request}');");
            let (_directory, config) = fixture(&[
                ("app.mjs", "export { default } from './entry.cjs';"),
                ("entry.cjs", &entry),
                (
                    "package.json",
                    r##"{"imports":{"#exact":"pkg/value.js","#extension":"pkg/value","#directory":"pkg/dir"}}"##,
                ),
                (
                    "node_modules/pkg/value.js",
                    "'use strict'; module.exports = 1;",
                ),
                (
                    "node_modules/pkg/dir/index.js",
                    "'use strict'; module.exports = 2;",
                ),
            ]);
            let result = build_react_client(&config);
            if exact {
                assert!(
                    result
                        .unwrap()
                        .modules
                        .iter()
                        .any(|m| m.source_path == "node_modules/pkg/value.js")
                );
            } else {
                assert_eq!(result.unwrap_err().code, "FE-REACT-BUILD-EXTERNAL");
            }
        }
    }

    #[test]
    fn client_commonjs_directory_requests_do_not_probe_files() {
        for request in ["./directory/", "./directory/."] {
            let source = format!("'use strict'; module.exports = require('{request}');");
            let (_directory, config) = fixture(&[
                ("app.mjs", "export { default } from './entry.cjs';"),
                ("entry.cjs", &source),
                (
                    "directory/.js",
                    "'use strict'; module.exports = 'wrong hidden file';",
                ),
                (
                    "directory/..js",
                    "'use strict'; module.exports = 'wrong dotted file';",
                ),
                (
                    "directory.js",
                    "'use strict'; module.exports = 'wrong sibling file';",
                ),
                ("directory/index.js", "'use strict'; exports.answer = 42;"),
            ]);
            let build = build_react_client(&config).expect("explicit directory require");
            assert_eq!(build.modules.len(), 3);
            assert!(
                build
                    .modules
                    .iter()
                    .any(|module| module.source_path == "directory/index.js")
            );
        }
    }

    #[test]
    fn client_untyped_packages_keep_unambiguous_module_syntax() {
        for source in ["console.log(import.meta.url);", "await Promise.resolve();"] {
            let (_directory, config) = fixture(&[
                ("app.mjs", "import 'provider';"),
                (
                    "node_modules/provider/package.json",
                    r#"{"main":"./index.js"}"#,
                ),
                ("node_modules/provider/index.js", source),
            ]);
            let build = build_react_client(&config).expect("module-only syntax selects ESM");
            assert!(build.supporting_assets.is_empty());
        }
        let (_directory, config) = fixture(&[
            ("app.mjs", "import 'provider';"),
            (
                "node_modules/provider/package.json",
                r#"{"main":"./index.js"}"#,
            ),
            (
                "node_modules/provider/index.js",
                "'use strict'; async function task() { await Promise.resolve(); } var text = 'import.meta';",
            ),
        ]);
        let build =
            build_react_client(&config).expect("nested await and string text remain CommonJS");
        assert_eq!(build.supporting_assets.len(), 1);
    }

    #[test]
    fn client_build_captures_installed_tsx_exports_private_imports_and_lazy_edges() {
        let files = [
            (
                "app.tsx",
                "import { Card } from '@ui/cards'; export { answer } from '@ui/cards/feature/answer'; export const load = () => import('@ui/cards/lazy'); export const app = <Card />;",
            ),
            (
                "node_modules/@ui/cards/package.json",
                r##"{"name":"@ui/cards","type":"module","imports":{"#label":"./src/label.ts"},"exports":{".":{"node":"./node.cjs","browser":"./src/card.tsx","import":"./wrong.mjs"},"./feature/*":"./src/*.ts","./lazy":"./src/lazy.mjs"}}"##,
            ),
            (
                "node_modules/@ui/cards/src/card.tsx",
                "import { label } from '#label'; export function Card() { return <span>{label}</span>; }",
            ),
            (
                "node_modules/@ui/cards/src/label.ts",
                "export const label: string = 'ready';",
            ),
            (
                "node_modules/@ui/cards/src/answer.ts",
                "export const answer: number = 42;",
            ),
            (
                "node_modules/@ui/cards/src/lazy.mjs",
                "export { answer } from '@ui/cards/feature/answer';",
            ),
            ("node_modules/@ui/cards/node.cjs", "module.exports = {};"),
            (
                "node_modules/@ui/cards/wrong.mjs",
                "throw 'wrong condition';",
            ),
        ];
        let (_directory, mut config) = fixture(&files);
        config.compile.generate_source_maps = true;
        config.externals.insert(
            "react/jsx-runtime".into(),
            "https://example.invalid/react-jsx.mjs".into(),
        );
        let build = build_react_client(&config).expect("installed ESM graph");
        assert_eq!(
            build
                .modules
                .iter()
                .map(|module| module.source_path.as_str())
                .collect::<Vec<_>>(),
            [
                "app.tsx",
                "node_modules/@ui/cards/src/answer.ts",
                "node_modules/@ui/cards/src/card.tsx",
                "node_modules/@ui/cards/src/label.ts",
                "node_modules/@ui/cards/src/lazy.mjs",
            ],
        );
        assert_eq!(build.package_inputs.len(), 1);
        assert_eq!(
            build.package_inputs[0].source_hash,
            ContentHash::compute(files[1].1.as_bytes()),
        );
        assert!(
            build
                .modules
                .iter()
                .all(|module| module.source_map.is_some())
        );
        let entry = &build.modules[0];
        assert!(entry.dependencies.iter().any(|dependency| {
            dependency.specifier == "@ui/cards/lazy"
                && dependency.target == asset_path("node_modules/@ui/cards/src/lazy.mjs")
        }));
        assert!(entry.code.contains("import("));
        assert!(!entry.code.contains("<Card"));
        build.verify_integrity().unwrap();
    }

    #[test]
    fn client_build_uses_module_entries_legacy_main_and_exact_package_subpaths() {
        let (_directory, config) = fixture(&[
            (
                "app.js",
                "import { dual } from 'dual'; import { legacy } from 'legacy'; import { implicit } from 'implicit'; import { sub } from '@scope/sub/part.js'; export { dual, legacy, implicit, sub };",
            ),
            (
                "node_modules/dual/package.json",
                r#"{"type":"commonjs","main":"main.cjs","module":"esm/index.js"}"#,
            ),
            (
                "node_modules/dual/esm/index.js",
                "export { dual } from './value.js';",
            ),
            ("node_modules/dual/esm/value.js", "export const dual = 1;"),
            (
                "node_modules/dual/main.cjs",
                "module.exports = { dual: 0 };",
            ),
            (
                "node_modules/legacy/package.json",
                r#"{"type":"module","main":"dist/main"}"#,
            ),
            (
                "node_modules/legacy/dist/main.js",
                "export const legacy = 2;",
            ),
            (
                "node_modules/implicit/index.js",
                "export const implicit = 3;",
            ),
            (
                "node_modules/@scope/sub/package.json",
                r#"{"type":"module"}"#,
            ),
            ("node_modules/@scope/sub/part.js", "export const sub = 4;"),
        ]);
        let build = build_react_client(&config).expect("legacy ESM distributions");
        assert_eq!(build.modules.len(), 6);
        assert_eq!(build.package_inputs.len(), 3);
        assert!(
            build
                .modules
                .iter()
                .any(|module| { module.source_path == "node_modules/dual/esm/value.js" })
        );
        assert!(
            !build
                .modules
                .iter()
                .any(|module| module.source_path.ends_with(".cjs"))
        );
    }

    #[test]
    fn client_package_exports_use_the_canonical_targets_nearest_format_scope() {
        for (outer_type, inner_type, accepted) in
            [("commonjs", "module", true), ("module", "commonjs", false)]
        {
            let outer = format!("{{\"type\":\"{outer_type}\",\"exports\":\"./nested/index.js\"}}");
            let inner = format!("{{\"type\":\"{inner_type}\"}}");
            let (_directory, config) = fixture(&[
                ("app.js", "export { value } from 'pkg';"),
                ("node_modules/pkg/package.json", &outer),
                ("node_modules/pkg/nested/package.json", &inner),
                (
                    "node_modules/pkg/nested/index.js",
                    "export const value = 42;",
                ),
            ]);
            let result = build_react_client(&config);
            if accepted {
                let build = result.expect("nearest scope declares ESM");
                assert_eq!(build.package_inputs.len(), 2);
                assert!(
                    build.package_inputs.iter().any(|input| {
                        input.source_path == "node_modules/pkg/nested/package.json"
                    })
                );
                build.verify_integrity().unwrap();
            } else {
                assert!(result.unwrap_err().message.contains("CommonJS"));
            }
        }
    }

    #[test]
    fn client_build_resolves_nearest_versions_self_references_and_package_aliases() {
        let (_directory, config) = fixture(&[
            (
                "app.js",
                "import { value } from 'wrapper'; import { other } from '#dep'; export { local } from 'app/local'; export { value, other };",
            ),
            (
                "package.json",
                r##"{"name":"app","type":"module","exports":{"./local":"./local.js"},"imports":{"#dep":"dep/other.mjs"}}"##,
            ),
            ("local.js", "export const local = 3;"),
            (
                "node_modules/wrapper/package.json",
                r#"{"name":"wrapper","exports":"./index.mjs"}"#,
            ),
            (
                "node_modules/wrapper/index.mjs",
                "import { nested } from 'dep'; export const value = nested;",
            ),
            (
                "node_modules/wrapper/node_modules/dep/package.json",
                r#"{"exports":"./nested.mjs"}"#,
            ),
            (
                "node_modules/wrapper/node_modules/dep/nested.mjs",
                "export const nested = 1;",
            ),
            (
                "node_modules/dep/package.json",
                r#"{"exports":{".":"./root.mjs","./other.mjs":"./other.mjs"}}"#,
            ),
            ("node_modules/dep/other.mjs", "export const other = 2;"),
            (
                "node_modules/dep/root.mjs",
                "throw 'wrong package version';",
            ),
        ]);
        let build = build_react_client(&config).expect("scoped package graph");
        assert_eq!(build.modules.len(), 5);
        assert_eq!(build.package_inputs.len(), 4);
        assert!(build.modules.iter().any(|module| {
            module.source_path == "node_modules/wrapper/node_modules/dep/nested.mjs"
        }));
        assert!(
            !build
                .modules
                .iter()
                .any(|module| { module.source_path == "node_modules/dep/root.mjs" })
        );
    }

    #[test]
    fn client_package_selection_preserves_condition_order_and_exports_precedence() {
        for (manifest, selected) in [
            (
                r#"{"module":"./module.mjs","exports":{"default":"./default.mjs","browser":"./browser.mjs"}}"#,
                "default.mjs",
            ),
            (
                r#"{"exports":{"browser":"./old.mjs","import":"./import.mjs","browser":"./browser.mjs"}}"#,
                "browser.mjs",
            ),
            (
                r#"{"exports":{"development":"./old.mjs","import":"./import.mjs","browser":"./browser.mjs"}}"#,
                "import.mjs",
            ),
        ] {
            let (_directory, config) = fixture(&[
                ("app.js", "export { value } from 'pkg';"),
                ("node_modules/pkg/package.json", manifest),
                ("node_modules/pkg/default.mjs", "export const value = 1;"),
                ("node_modules/pkg/browser.mjs", "export const value = 2;"),
                ("node_modules/pkg/import.mjs", "export const value = 3;"),
                ("node_modules/pkg/module.mjs", "export const value = 4;"),
                ("node_modules/pkg/old.mjs", "export const value = 5;"),
            ]);
            let build = build_react_client(&config).unwrap();
            assert_eq!(build.modules.len(), 2);
            assert_eq!(
                build.modules[1].source_path,
                format!("node_modules/pkg/{selected}"),
            );
        }
    }

    #[test]
    fn client_package_failures_never_fall_through_to_another_target_or_version() {
        for (request, manifest, message) in [
            (
                "pkg/private",
                r#"{"exports":{"./public":"./good.mjs"}}"#,
                "not exported",
            ),
            (
                "pkg/private",
                r#"{"exports":{"./private":null,"./*":"./good.mjs"}}"#,
                "not exported",
            ),
            (
                "pkg",
                r#"{"exports":{"browser":"./missing.mjs","default":"./good.mjs"}}"#,
                "cannot resolve",
            ),
            (
                "pkg",
                r#"{"exports":["./missing.mjs","./good.mjs"]}"#,
                "cannot resolve",
            ),
            (
                "pkg",
                r#"{"module":"./missing.mjs","main":"./good.mjs"}"#,
                "cannot resolve",
            ),
            (
                "pkg",
                r#"{"exports":{"0":"./good.mjs","browser":"./good.mjs"}}"#,
                "numeric property",
            ),
            (
                "pkg",
                r#"{"type":"commonjs","main":"./plain.js"}"#,
                "CommonJS",
            ),
            ("pkg", r#"{"module":"./main.cjs"}"#, "CommonJS"),
            ("pkg", r#"{"exports":"./types.d.ts"}"#, "declaration file"),
            ("pkg", r#"{"exports":"./types.d.cts"}"#, "declaration file"),
            ("pkg", r#"{"exports":"./TYPES.D.TS"}"#, "declaration file"),
            ("pkg", r#"{"exports":"./%2e%2e/outside.mjs"}"#, "invalid"),
            ("pkg/x", r#"{"exports":{"./*":"./%2f*.mjs"}}"#, "invalid"),
        ] {
            let entry = format!("import '{request}';");
            let (_directory, config) = fixture(&[
                ("app.js", &entry),
                ("node_modules/pkg/package.json", manifest),
                ("node_modules/pkg/good.mjs", "export const good = true;"),
                (
                    "node_modules/pkg/private.js",
                    "export const privateValue = true;",
                ),
                ("node_modules/pkg/plain.js", "this.changed = true;"),
                ("node_modules/pkg/main.cjs", "module.exports = {};"),
                (
                    "node_modules/pkg/types.d.ts",
                    "export declare const value: number;",
                ),
                (
                    "node_modules/pkg/types.d.cts",
                    "export declare const cjsValue: number;",
                ),
                (
                    "node_modules/pkg/TYPES.D.TS",
                    "export declare const upperValue: number;",
                ),
            ]);
            let error = build_react_client(&config).expect_err("invalid selected package");
            assert!(
                error.message.contains(message),
                "{request} {manifest}: {error}"
            );
        }
        let (_directory, config) = fixture(&[
            ("app.js", "import 'wrapper';"),
            (
                "node_modules/wrapper/package.json",
                r#"{"exports":"./index.mjs"}"#,
            ),
            ("node_modules/wrapper/index.mjs", "import 'pkg';"),
            (
                "node_modules/wrapper/node_modules/pkg/package.json",
                r#"{"exports":"./missing.mjs"}"#,
            ),
            (
                "node_modules/pkg/package.json",
                r#"{"exports":"./good.mjs"}"#,
            ),
            ("node_modules/pkg/good.mjs", "export const wrong = true;"),
        ]);
        assert!(
            build_react_client(&config)
                .unwrap_err()
                .message
                .contains("cannot resolve")
        );
    }

    #[test]
    fn client_package_manifests_bind_identity_and_share_all_build_budgets() {
        let files = [
            (
                "app.js",
                "import { value } from 'pkg'; export { value }; export const load = () => import('pkg');",
            ),
            (
                "node_modules/pkg/package.json",
                r#"{"type":"module","exports":"./index.js"}"#,
            ),
            ("node_modules/pkg/index.js", "export const value = 42;"),
        ];
        let (_first, config) = fixture(&files);
        let (_second, mut relocated) = fixture(&files);
        let build = build_react_client(&config).unwrap();
        assert_eq!(build, build_react_client(&relocated).unwrap());
        assert_eq!(build.package_inputs.len(), 1);
        let bytes = files.iter().map(|(_, source)| source.len()).sum::<usize>();
        relocated.max_source_bytes = bytes;
        build_react_client(&relocated).expect("each manifest is charged once");
        relocated.max_source_bytes = bytes - 1;
        assert_eq!(
            build_react_client(&relocated).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        relocated.max_source_bytes = config.max_source_bytes;
        relocated.max_modules = 1;
        assert_eq!(
            build_react_client(&relocated).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        relocated.max_modules = config.max_modules;
        relocated.max_output_bytes = build
            .modules
            .iter()
            .map(|module| module.code.len() + module.source_map.as_ref().map_or(0, String::len))
            .sum();
        assert_eq!(
            build_react_client(&relocated).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
        relocated.max_output_bytes = config.max_output_bytes;
        fs::write(
            relocated.project_root.join("node_modules/pkg/package.json"),
            r#"{"type":"module","exports":"./index.js","version":"2.0.0"}"#,
        )
        .unwrap();
        let changed = build_react_client(&relocated).unwrap();
        assert_eq!(build.modules, changed.modules);
        assert_ne!(build.graph_hash, changed.graph_hash);
        let mut tampered = build.clone();
        tampered.package_inputs[0].source_hash = ContentHash::compute(b"changed manifest");
        assert!(tampered.verify_integrity().is_err());
        tampered = build.clone();
        tampered.package_inputs.clear();
        assert!(tampered.verify_integrity().is_err());
        fs::write(
            relocated.project_root.join("node_modules/pkg/package.json"),
            format!(
                "{{\"exports\":\"./index.js\",\"padding\":\"{}\"}}",
                "x".repeat(MAX_PACKAGE_MANIFEST_BYTES as usize),
            ),
        )
        .unwrap();
        assert_eq!(
            build_react_client(&relocated).unwrap_err().code,
            "FE-REACT-BUILD-LIMIT"
        );
    }

    #[test]
    fn client_external_override_and_old_graph_identity_remain_unchanged() {
        let (_directory, mut config) = fixture(&[
            ("app.js", "export { value } from 'pkg';"),
            (
                "node_modules/pkg/package.json",
                "invalid JSON must not be read",
            ),
        ]);
        config
            .externals
            .insert("pkg".into(), "https://example.invalid/pkg.mjs".into());
        let build = build_react_client(&config).expect("explicit provider wins");
        assert_eq!(build.modules.len(), 1);
        assert!(build.package_inputs.is_empty());
        let old_identity = serde_json::to_vec(&(
            REACT_CLIENT_BUILD_SCHEMA_VERSION,
            &build.entry_asset,
            build.config_hash,
            &build.import_map,
            &build.modules,
        ))
        .unwrap();
        assert_eq!(build.graph_hash, ContentHash::compute(&old_identity));
        let encoded = serde_json::to_value(&build).unwrap();
        assert!(encoded.get("package_inputs").is_none());
        let decoded: ReactClientBuild = serde_json::from_value(encoded).unwrap();
        decoded.verify_integrity().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn client_package_manifests_and_targets_cannot_escape_through_symlinks() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        fs::write(
            outside.path().join("package.json"),
            r#"{"exports":"./index.mjs"}"#,
        )
        .unwrap();
        fs::write(outside.path().join("index.mjs"), "export const value = 99;").unwrap();
        let (_directory, config) = fixture(&[
            ("app.js", "import 'pkg';"),
            ("node_modules/pkg/index.mjs", "export const value = 1;"),
        ]);
        symlink(
            outside.path().join("package.json"),
            config.project_root.join("node_modules/pkg/package.json"),
        )
        .unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-ROOT"
        );
        let (_directory, config) = fixture(&[
            ("app.js", "import 'pkg';"),
            (
                "node_modules/pkg/package.json",
                r#"{"exports":"./linked.mjs"}"#,
            ),
        ]);
        symlink(
            outside.path().join("index.mjs"),
            config.project_root.join("node_modules/pkg/linked.mjs"),
        )
        .unwrap();
        assert_eq!(
            build_react_client(&config).unwrap_err().code,
            "FE-REACT-BUILD-ROOT"
        );
        let (_directory, config) = fixture(&[
            ("app.js", "export { value } from 'pkg';"),
            (
                "metadata/pkg-manifest.json",
                r#"{"type":"commonjs","exports":"./linked.js"}"#,
            ),
            ("node_modules/pkg/runtime.mjs", "export const value = 42;"),
        ]);
        symlink(
            config.project_root.join("metadata/pkg-manifest.json"),
            config.project_root.join("node_modules/pkg/package.json"),
        )
        .unwrap();
        symlink(
            config.project_root.join("node_modules/pkg/runtime.mjs"),
            config.project_root.join("node_modules/pkg/linked.js"),
        )
        .unwrap();
        let build = build_react_client(&config).expect("in-root canonical source and metadata");
        assert_eq!(
            build.package_inputs[0].source_path,
            "metadata/pkg-manifest.json"
        );
        assert_eq!(build.modules[1].source_path, "node_modules/pkg/runtime.mjs");
        build.verify_integrity().unwrap();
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
    fn emitted_typescript_extensions_keep_exact_files_and_root_bounds() {
        let (directory, _) = fixture(&[
            ("app.ts", ""),
            ("app.js", ""),
            ("exact.js", ""),
            ("exact.ts", ""),
            ("card.ts", ""),
            ("card.tsx", ""),
            ("schema.d.ts", ""),
            ("schema.D.ts", ""),
            ("schema.d.cts", ""),
            ("schema.D.MTS", ""),
            ("nested/entry.mts", ""),
            ("logic.mts", ""),
        ]);
        let root = directory.path().canonicalize().unwrap();
        let resolve = |entry: &str, specifier: &str| {
            resolve_local_source(&root.join(entry), specifier, &root)
        };
        for path in ["./schema.d.ts", "./schema.d.cts", "./schema.D.MTS"] {
            let error = resolve("app.ts", path).unwrap_err();
            assert_eq!(error.code, "FE-REACT-BUILD-FORMAT");
            assert!(error.message.contains("declaration file"), "{error}");
        }
        assert_eq!(
            resolve("app.ts", "./exact.js").unwrap(),
            root.join("exact.js")
        );
        assert_eq!(
            resolve("app.ts", "./card.js").unwrap_err().code,
            "FE-REACT-BUILD-AMBIGUOUS"
        );
        assert_eq!(
            resolve("app.js", "./logic.mjs").unwrap_err().code,
            "FE-REACT-BUILD-MISSING"
        );
        assert_eq!(
            resolve("app.ts", "./schema.d.js").unwrap_err().code,
            "FE-REACT-BUILD-MISSING"
        );
        assert_eq!(
            resolve("app.ts", "./schema.D.js").unwrap_err().code,
            "FE-REACT-BUILD-MISSING"
        );
        assert_eq!(
            resolve("nested/entry.mts", "../logic.mjs").unwrap(),
            root.join("logic.mts")
        );
        let nested = root.join("nested");
        assert_eq!(
            resolve_local_source(&nested.join("entry.mts"), "../logic.mjs", &nested)
                .unwrap_err()
                .code,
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
    fn client_build_captures_typed_lazy_json_as_one_shared_esm_asset() {
        let (directory, mut config) = fixture(&[
            (
                "entry.js",
                "import data from './data.json' with { type: 'json' };\nexport const load = () => import /* lazy */ (('./data.json'), {\n'with': { 'type': 'json' }\n});\nexport const same = async () => (await load()).default === data;",
            ),
            ("data.json", r#"{"answer":42}"#),
        ]);
        config.compile.generate_source_maps = true;
        let build = build_react_client(&config).unwrap();
        build.verify_integrity().unwrap();
        assert_eq!(build.modules.len(), 2);
        let entry = build
            .modules
            .iter()
            .find(|module| module.asset_path == build.entry_asset)
            .unwrap();
        assert_eq!(entry.dependencies.len(), 2);
        assert_eq!(entry.dependencies[0].target, entry.dependencies[1].target);
        assert!(!entry.code.contains("'json'"));
        assert!(entry.code.contains("import /* lazy */"));
        let map: serde_json::Value =
            serde_json::from_str(entry.source_map.as_ref().unwrap()).unwrap();
        assert_eq!(
            map["sourcesContent"][0],
            fs::read_to_string(&config.entry).unwrap()
        );
        assert_eq!(build, build_react_client(&config).unwrap());
        fs::write(directory.path().join("data.json"), r#"{"answer":43}"#).unwrap();
        assert_ne!(
            build.graph_hash,
            build_react_client(&config).unwrap().graph_hash
        );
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
                "export const load = () => import('./code.js', { with: { type: 'json' } });",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "export const load = () => import('./data.json', { with: { type: 'css' } });",
                "FE-REACT-BUILD-ATTRIBUTES",
            ),
            (
                "export const load = () => import('./data.json', { with: { type: 'json', type: 'json' } });",
                "FE-REACT-BUILD-DYNAMIC",
            ),
            (
                "export const load = () => import('./data.json', { with: { type: 'json' }, extra: effect() });",
                "FE-REACT-BUILD-DYNAMIC",
            ),
            (
                "export const load = () => import('./data.json', { get with() { return {}; } });",
                "FE-REACT-BUILD-DYNAMIC",
            ),
            (
                "export const load = () => import('./data.json', { with: { [key()]: 'json' } });",
                "FE-REACT-BUILD-DYNAMIC",
            ),
            (
                "export const load = () => import('./data.json', { with: { type: value } });",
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
            &tampered.package_inputs,
            &tampered.supporting_assets,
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
    fn typed_sites_remap_import_edits_before_and_inside_nested_calls() {
        let source = "import value from './x'; hostcall(import('./y'), hostcall('7'));";
        let outer_start = source.find("hostcall").unwrap();
        let inner_start = source.rfind("hostcall").unwrap();
        let annotations = Some(vec![
            TypedHostcallAnnotation {
                start_offset: outer_start as u64,
                end_offset: source.rfind(';').unwrap() as u64,
                capability: "outer:operation".to_string(),
            },
            TypedHostcallAnnotation {
                start_offset: inner_start as u64,
                end_offset: (inner_start + "hostcall('7')".len()) as u64,
                capability: "inner:operation".to_string(),
            },
        ]);
        let specifier = source.find("'./y'").unwrap();
        let edits = [
            SourceEdit {
                start: 0,
                end: source.find(';').unwrap() + 1,
                replacement: "import value from './modules/long-x.mjs';".to_string(),
            },
            SourceEdit {
                start: specifier,
                end: specifier + "'./y'".len(),
                replacement: "'./modules/long-y.mjs'".to_string(),
            },
        ];
        let generated = apply_edits(source, &edits).unwrap();
        let remapped = remap_typed_hostcall_annotations(annotations, source, &edits)
            .unwrap()
            .unwrap();
        assert_eq!(
            &generated[remapped[0].start_offset as usize..remapped[0].end_offset as usize],
            "hostcall(import('./modules/long-y.mjs'), hostcall('7'))"
        );
        assert_eq!(
            &generated[remapped[1].start_offset as usize..remapped[1].end_offset as usize],
            "hostcall('7')"
        );
        assert_eq!(
            remap_typed_hostcall_annotations(Some(Vec::new()), source, &edits).unwrap(),
            Some(Vec::new())
        );
        assert_eq!(
            remap_typed_hostcall_annotations(None, source, &edits).unwrap(),
            None
        );

        let overwrite = [SourceEdit {
            start: outer_start,
            end: outer_start + 8,
            replacement: "other".to_string(),
        }];
        let original = Some(vec![TypedHostcallAnnotation {
            start_offset: outer_start as u64,
            end_offset: source.rfind(';').unwrap() as u64,
            capability: "outer:operation".to_string(),
        }]);
        assert_eq!(
            remap_typed_hostcall_annotations(original, source, &overwrite)
                .unwrap_err()
                .code,
            "FE-REACT-BUILD-TYPED-HOSTCALL"
        );
    }

    #[test]
    fn react_ssr_preserves_typed_authority_through_capture_and_resolver_delivery() {
        let entry_source = r#"
import { amount } from './deep/value.ts';
function local(hostcall) { return hostcall<"domain/type">('local'); }
export default function App() {
  const value = hostcall<"builtin:JsonParse">(...['2']);
  return <section>{amount + value}<span>{local((x) => x)}</span></section>;
}
"#;
        let (_dir, config) = fixture(&[
            ("entry.tsx", entry_source),
            (
                "deep/value.ts",
                r#"export const amount: number = hostcall<"builtin:JsonParse">('7') + 1;"#,
            ),
        ]);
        let built =
            build_react_ssr(&config).expect("captured typed calls retain exact builtin targets");
        assert_eq!(
            built.rendered_html,
            "<section>10<span>local</span></section>"
        );
        assert_eq!(built.modules.len(), 2);
        for module in &built.modules {
            let annotations = module
                .typed_hostcall_annotations
                .as_ref()
                .expect("typed contract retained");
            assert!(!annotations.is_empty());
            for annotation in annotations {
                let site =
                    &module.code[annotation.start_offset as usize..annotation.end_offset as usize];
                assert!(
                    site.starts_with("hostcall(") && site.ends_with(')'),
                    "{site}"
                );
            }
        }
        let entry = built
            .modules
            .iter()
            .find(|module| module.source_path == "entry.tsx")
            .unwrap();
        assert_eq!(
            entry.source_hash,
            ContentHash::compute(entry_source.as_bytes())
        );
        built.verify_integrity().unwrap();
        let decoded: ReactSsrBuild =
            serde_json::from_slice(&serde_json::to_vec(&built).unwrap()).unwrap();
        decoded
            .verify_integrity()
            .expect("serialized graph retains native authority provenance");
        assert_eq!(decoded, built);
        let mut tampered = built;
        tampered.modules[0]
            .typed_hostcall_annotations
            .as_mut()
            .unwrap()[0]
            .capability = "fs:write".to_string();
        assert!(
            tampered.verify_integrity().is_err(),
            "graph identity must authenticate the typed target"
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

        // Keep the correct root and a valid checksum while changing only the
        // provider imported by the page.
        let mut stale_page = hydration.clone();
        stale_page.index_html = stale_page
            .index_html
            .replace("react-dom-client.mjs", "previous-client.mjs");
        stale_page.index_html_hash = ContentHash::compute(stale_page.index_html.as_bytes());
        assert_ne!(stale_page.index_html_hash, hydration.index_html_hash);
        assert_eq!(
            stale_page.verify_integrity().unwrap_err().code,
            "FE-REACT-HYDRATION-INTEGRITY"
        );

        // A syntactically valid bootstrap can still reference the wrong graph,
        // even with a matching manifest and index regenerated around its hash.
        let mut stale_script = hydration.clone();
        stale_script.bootstrap_code = stale_script.bootstrap_code.replace(
            &stale_script.client_graph_hash.to_hex(),
            &stale_script.ssr_graph_hash.to_hex(),
        );
        stale_script.bootstrap_hash = ContentHash::compute(stale_script.bootstrap_code.as_bytes());
        assert_ne!(stale_script.bootstrap_hash, hydration.bootstrap_hash);
        stale_script.hydration_hash = hydration_identity_hash(
            &stale_script.container_id,
            &stale_script.entry_asset,
            &stale_script.bootstrap_asset,
            stale_script.client_graph_hash,
            stale_script.ssr_graph_hash,
            stale_script.html_hash,
            stale_script.bootstrap_hash,
        )
        .unwrap();
        stale_script.index_html = generate_hydration_index_html(
            &stale_script.client,
            &stale_script.ssr,
            stale_script.hydration_hash,
        )
        .unwrap();
        stale_script.index_html_hash = ContentHash::compute(stale_script.index_html.as_bytes());
        assert_eq!(
            stale_script.verify_integrity().unwrap_err().code,
            "FE-REACT-HYDRATION-INTEGRITY"
        );

        let mut tampered_html = hydration;
        tampered_html.index_html = tampered_html
            .index_html
            .replace("data-franken-hydration-hash", "data-wrong-hash");
        assert!(tampered_html.verify_integrity().is_err());
    }

    #[test]
    fn react_hydration_ids_follow_tree_slots_across_rerenders_and_wrappers() {
        let (_dir, mut config) = fixture(&[
            (
                "entry.js",
                r#"
import { createElement as h, useId, useState, memo, forwardRef } from "react";
import { Field } from "./field.js";
const Part = memo(forwardRef((props, ref) => h("b", { id: useId() }, h(Field))));
export default function Form() {
  const id = useId();
  const [value, setValue] = useState(0);
  if (value === 0) setValue(1);
  return h("div", { id }, h(Field), null, h(Part));
}
"#,
            ),
            (
                "field.js",
                r#"
import React from "react";
export function Field() {
  return React.createElement("i", { id: React.useId() }, React.useId());
}
"#,
            ),
        ]);
        for provider in ["react", "react-dom/client"] {
            config.externals.insert(
                provider.to_string(),
                format!("https://example.test/{provider}.mjs"),
            );
        }
        let built = build_react_hydration(&config).expect("multi-file form hydration");
        assert_eq!(
            built.ssr.rendered_html,
            r#"<div id=":R0:"><i id=":R3:">:R3H1:</i><b id=":R7:"><i id=":Rf:">:RfH1:</i></b></div>"#
        );
        assert_eq!(built, build_react_hydration(&config).unwrap());
    }

    #[test]
    fn react_ssr_ids_keep_deep_slots_and_reset_between_roots() {
        let (_dir, config) = fixture(&[(
            "entry.js",
            r#"
import { createElement as h, useId } from "react";
import { __frankenRenderSsrEntry as render } from "react/jsx-runtime";
function Field() { return h("i", { id: useId() }, useId()); }
let nested = h(Field);
for (let i = 0; i < 16; i++) nested = [nested, null];
export default function Form() {
  const first = useId();
  const child = JSON.parse(render({ default: nested })).html;
  return h("b", { id: first, title: useId(), dangerouslySetInnerHTML: { __html: child } });
}
"#,
        )]);
        let built = build_react_ssr(&config).expect("nested SSR ID allocation");
        assert_eq!(
            built.rendered_html,
            r#"<b id=":R0:" title=":R0H1:"><i id=":R1alalal:">:R1alalalH1:</i></b>"#
        );
    }

    #[test]
    fn react_ssr_hooks_queue_updates_with_current_reducer_and_initialize_once() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, useState, useReducer } from "react";
let stateInitializations = 0;
let reducerInitializations = 0;
const observations = [];
export default function Counter() {
  const [count, setCount] = useState(() => {
    stateInitializations += 1;
    return 0;
  });
  const [total, dispatch] = useReducer(
    (value, action) => value * 10 + action + count,
    2,
    value => {
      reducerInitializations += 1;
      return value * 2;
    }
  );
  const before = count + ":" + total;
  if (count === 0) {
    setCount(value => value + 1);
    setCount(value => value * 3);
    dispatch(5);
    dispatch(7);
  }
  observations.push(before + ":" + count + ":" + total);
  return h("output", null, [
    count, total, stateInitializations, reducerInitializations, observations.join(",")
  ].join("|"));
}
"#,
        )]);
        let built = build_react_ssr(&config).expect("queued server render updates");
        assert_eq!(
            built.rendered_html,
            "<output>3|490|1|1|0:4:0:4,3:490:3:490</output>"
        );
        built.verify_integrity().unwrap();
        assert_eq!(built, build_react_ssr(&config).unwrap());
    }

    #[test]
    fn react_ssr_hooks_isolate_roots_nested_components_and_siblings() {
        for (export, root_kind) in [
            ("export default Page;", "function_component"),
            ("export { Page as render };", "named_render"),
            ("export { Page as App };", "named_app"),
            ("export default h(Page);", "element"),
        ] {
            let source = r#"
import { createElement as h, useState } from "react";
let parentRenders = 0;
function Leaf(props) {
  const [value, setValue] = useState(() => props.start);
  if (value === props.start) setValue(previous => previous + 1);
  if (props.updateParent) props.updateParent(99);
  return h("b", null, value);
}
function Page() {
  parentRenders += 1;
  const [value, setValue] = useState(1);
  if (value === 1) setValue(2);
  return h("main", null,
    h("span", null, value + ":" + parentRenders),
    h(Leaf, { start: 10, updateParent: setValue }),
    h(Leaf, { start: 20 })
  );
}
__ENTRY_EXPORT__
"#
            .replace("__ENTRY_EXPORT__", export);
            let (_dir, config) = fixture(&[("entry.jsx", &source)]);
            let built = build_react_ssr(&config).expect("root and nested component hook frames");
            assert_eq!(built.rendered_root_kind, root_kind, "{export}");
            assert_eq!(
                built.rendered_html, "<main><span>2:2</span><b>11</b><b>21</b></main>",
                "{export}"
            );
        }
    }

    #[test]
    fn react_ssr_hooks_preserve_ref_callback_and_memo_identity_with_exact_dependencies() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, useState, useRef, useMemo, useCallback } from "react";
let stableMemoCalls = 0;
let signedZeroMemoCalls = 0;
let untrackedMemoCalls = 0;
let firstRef;
let firstMemo;
let firstCallback;
let firstSetter;
let identitiesMatch = true;
export default function Memoized() {
  const [pass, setPass] = useState(0);
  const ref = useRef({ renders: 0 });
  ref.current.renders += 1;
  const stable = useMemo(() => ({ id: ++stableMemoCalls }), [NaN]);
  useMemo(() => ++signedZeroMemoCalls, [pass === 0 ? 0 : -0]);
  useMemo(() => ++untrackedMemoCalls);
  const callback = useCallback(() => stable.id, [stable]);
  if (pass === 0) {
    firstRef = ref;
    firstMemo = stable;
    firstCallback = callback;
    firstSetter = setPass;
  } else {
    identitiesMatch = identitiesMatch && ref === firstRef && stable === firstMemo
      && callback === firstCallback && setPass === firstSetter;
  }
  if (pass < 2) setPass(pass + 1);
  return h("output", null, [
    stableMemoCalls, signedZeroMemoCalls, untrackedMemoCalls,
    ref.current.renders, identitiesMatch, callback(), pass
  ].join("|"));
}
"#,
        )]);
        let built = build_react_ssr(&config).expect("server memo and ref identities");
        assert_eq!(built.rendered_html, "<output>1|2|3|3|true|1|2</output>");
    }

    #[test]
    fn react_ssr_context_scopes_nested_providers_consumers_and_undefined_values() {
        let (_dir, config) = fixture(&[
            (
                "entry.jsx",
                r#"
import { useContext } from "react";
import { Theme, Scale } from "./contexts.js";
function Read(props) {
  return <b>{props.label + ":" + String(useContext(Theme)) + ":" + useContext(Scale)}</b>;
}
export default function App() {
  return <main>
    <Read label="default" />
    <Theme.Provider value="outer">
      <Read label="outer" />
      <Scale.Provider value={9}>
        <Theme.Provider value="inner">
          <Read label="inner" />
          <Theme.Consumer>{value => <i>{value}</i>}</Theme.Consumer>
        </Theme.Provider>
        <Read label="restored" />
        <Theme.Provider value={undefined}><Read label="undefined" /></Theme.Provider>
      </Scale.Provider>
      <Read label="outer-again" />
    </Theme.Provider>
    <Read label="final" />
  </main>;
}
"#,
            ),
            (
                "contexts.js",
                r#"
import { createContext } from "react";
export const Theme = createContext("base");
export const Scale = createContext(7);
"#,
            ),
        ]);
        let built = build_react_ssr(&config).expect("scoped cross-module server context");
        assert_eq!(
            built.rendered_html,
            "<main><b>default:base:7</b><b>outer:outer:7</b><b>inner:inner:9</b><i>inner</i><b>restored:outer:9</b><b>undefined:undefined:9</b><b>outer-again:outer:7</b><b>final:base:7</b></main>"
        );
        assert_eq!(built.rendered_element_count, 9);
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_server_hooks_skip_effects_subscriptions_and_client_snapshots() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import {
  createElement as h, useState, useRef, useEffect, useLayoutEffect,
  useInsertionEffect, useImperativeHandle, useDebugValue, useSyncExternalStore
} from "react";
let clientCalls = 0;
let serverReads = 0;
function forbiddenClientCallback() {
  clientCalls += 1;
  throw new Error("client callback executed during SSR");
}
export default function Snapshot() {
  const [pass, setPass] = useState(0);
  const ref = useRef(null);
  useEffect(forbiddenClientCallback, []);
  useLayoutEffect(forbiddenClientCallback, []);
  useInsertionEffect(forbiddenClientCallback, []);
  useImperativeHandle(ref, forbiddenClientCallback, []);
  useDebugValue("snapshot", forbiddenClientCallback);
  const snapshot = useSyncExternalStore(
    forbiddenClientCallback, forbiddenClientCallback, () => {
      serverReads += 1;
      return "server";
    }
  );
  if (pass === 0) setPass(1);
  return h("output", null, [
    snapshot, clientCalls, serverReads, String(ref.current)
  ].join("|"));
}
"#,
        )]);
        let built = build_react_ssr(&config).expect("server snapshot and inert client effects");
        assert_eq!(built.rendered_html, "<output>server|0|2|null</output>");
    }

    #[test]
    fn react_ssr_hooks_bound_render_phase_retries_and_reject_new_hook_slots() {
        // React 18's server counter permits the initial pass plus 25 retries
        // when the last pass converges without scheduling another update.
        for limit in [25, 26] {
            let source = r#"
import { createElement as h, useState } from "react";
export default function Retry() {
  const [value, setValue] = useState(0);
  if (value < __LIMIT__) setValue(value + 1);
  return h("b", null, value);
}
"#
            .replace("__LIMIT__", &limit.to_string());
            let (_dir, config) = fixture(&[("entry.jsx", &source)]);
            if limit == 25 {
                let built = build_react_ssr(&config).expect("bounded server rerenders converge");
                assert_eq!(built.rendered_html, "<b>25</b>");
            } else {
                let error =
                    build_react_ssr(&config).expect_err("unbounded server rerender refused");
                assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
                assert!(error.message.contains("Too many re-renders"), "{error}");
            }
        }
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, useState, useRef } from "react";
export default function ExtraHook() {
  const [value, setValue] = useState(0);
  if (value === 0) setValue(1);
  if (value === 1) useRef(null);
  return h("b", null, value);
}
"#,
        )]);
        let error = build_react_ssr(&config).expect_err("new server hook slot on rerender refused");
        assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
        assert!(error.message.contains("more hooks"), "{error}");
    }

    #[test]
    fn react_ssr_hooks_reject_calls_outside_components_and_missing_server_snapshots() {
        for source in [
            r#"
import { useId } from "react";
export default useId();
"#,
            r#"
import { createElement as h, useState } from "react";
useState(0);
export default h("b", null, "unreachable");
"#,
            r#"
import { createElement as h, useEffect } from "react";
useEffect(() => {});
export default h("b", null, "unreachable");
"#,
            r#"
import { createElement as h, useSyncExternalStore } from "react";
export default function MissingSnapshot() {
  return h("b", null, useSyncExternalStore(() => () => {}, () => "client"));
}
"#,
        ] {
            let (_dir, config) = fixture(&[("entry.jsx", source)]);
            let error = build_react_ssr(&config).expect_err("invalid server hook use refused");
            assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
        }
    }

    #[test]
    fn react_ssr_throw_restores_context_and_hooks_before_next_render_in_same_realm() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, createContext, useContext, useState } from "react";
import { __frankenRenderSsrEntry as render } from "react/jsx-runtime";
const Scope = createContext("default");
let savedSetter;
function Boom() {
  const [value, setValue] = useState(0);
  savedSetter = setValue;
  if (value === 0) setValue(1);
  throw new Error("render failed");
}
let caught = false;
try {
  render({ default: h(Scope.Provider, { value: "leaked" }, h(Boom)) });
} catch (error) {
  caught = error.message === "render failed";
}
let outsideRejected = false;
try { useState(99); } catch (error) { outsideRejected = true; }
savedSetter(123);
function Good() {
  const [value] = useState(5);
  return h("b", null, useContext(Scope) + ":" + value);
}
const afterFailure = JSON.parse(render({ default: Good })).html;
const underProvider = JSON.parse(render({
  default: h(Scope.Provider, { value: "scoped" }, h(Good))
})).html;
const afterSuccess = JSON.parse(render({ default: Good })).html;
export default h("output", null, [
  caught, outsideRejected,
  afterFailure === "<b>default:5</b>",
  underProvider === "<b>scoped:5</b>",
  afterSuccess === "<b>default:5</b>"
].join("|"));
"#,
        )]);
        let built = build_react_ssr(&config).expect("same-realm render failure cleanup");
        assert_eq!(
            built.rendered_html,
            "<output>true|true|true|true|true</output>"
        );
    }

    #[test]
    fn react_ssr_wrapped_roots_preserve_hook_frames_and_layer_default_props() {
        for (export, root_kind) in [
            ("export default Wrapped;", "function_component"),
            ("export { Wrapped as render };", "named_render"),
            ("export { Wrapped as App };", "named_app"),
            ("export default h(Wrapped);", "element"),
        ] {
            let source = r#"
import { createElement as h, memo, forwardRef, useState } from "react";
function Render(props, ref) {
  const [value, setValue] = useState(0);
  if (value === 0) setValue(1);
  return h("b", null, [props.label, ref === null, value, String(props.ignored)].join(":"));
}
Render.defaultProps = { ignored: "render-function-default" };
const Forward = forwardRef(Render);
Forward.defaultProps = { label: "inner" };
const Inner = memo(Forward, () => { throw new Error("server comparator called"); });
Inner.defaultProps = { label: "outer" };
const Wrapped = memo(Inner, () => { throw new Error("server comparator called"); });
__ENTRY_EXPORT__
"#
            .replace("__ENTRY_EXPORT__", export);
            let (_dir, config) = fixture(&[("entry.jsx", &source)]);
            let built = build_react_ssr(&config).expect("memo and forwardRef entry component");
            assert_eq!(built.rendered_root_kind, root_kind, "{export}");
            assert_eq!(
                built.rendered_html, "<b>outer:true:1:undefined</b>",
                "{export}"
            );
            built.verify_integrity().unwrap();
        }
    }

    #[test]
    fn react_ssr_wrappers_forward_refs_without_mounting_refs_or_comparing_siblings() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import {
  createElement as h, memo, forwardRef, createRef, createContext,
  useContext, useState, useImperativeHandle
} from "react";
const Scope = createContext("default");
const objectRef = createRef();
let refCalls = 0;
function callbackRef() { refCalls += 1; }
const Forward = forwardRef(function Item(props, ref) {
  const [value, setValue] = useState(() => props.start);
  if (value === props.start) setValue(previous => previous + 1);
  useImperativeHandle(ref, () => { throw new Error("imperative handle mounted"); }, []);
  const kind = ref === objectRef ? "object" : ref === callbackRef ? "callback" : ref === null ? "null" : "wrong";
  return h("b", null, [kind, value, refCalls, String(objectRef.current), useContext(Scope)].join(":"));
});
const Wrapped = memo(memo(Forward, () => { throw new Error("inner comparator called"); }),
  () => { throw new Error("outer comparator called"); });
export default function App() {
  return h(Scope.Provider, { value: "scoped" }, h("main", null,
    h(Wrapped, { start: 1, ref: objectRef }),
    h(Wrapped, { start: 10, ref: callbackRef }),
    h(Wrapped, { start: 20 }),
    h("i", { ref: callbackRef }, String(createRef() !== objectRef))
  ));
}
"#,
        )]);
        let built =
            build_react_ssr(&config).expect("forwarded server refs and isolated wrapper hooks");
        assert_eq!(
            built.rendered_html,
            "<main><b>object:2:0:null:scoped</b><b>callback:11:0:null:scoped</b><b>null:21:0:null:scoped</b><i>true</i></main>"
        );
    }

    #[test]
    fn react_ssr_jsx_and_clone_preserve_refs_and_restore_explicit_undefined_defaults() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, cloneElement, createRef, forwardRef } from "react";
import { jsx } from "react/jsx-runtime";
import { jsxDEV } from "react/jsx-dev-runtime";
const first = createRef();
const second = createRef();
const Item = forwardRef((props, ref) => h("b", null, [
  ref === first ? "first" : ref === second ? "second" : ref === null ? "null" : "wrong",
  props.color, String(props.size), String(props.children)
].join(":")));
Item.defaultProps = { color: "default", size: 5, children: "child" };
const original = h(Item, { ref: first, key: "original", color: "blue", size: null }, "original-child");
const replaced = cloneElement(original, { ref: second, color: undefined, key: undefined });
const retained = cloneElement(original, { ref: undefined, color: undefined });
const cleared = cloneElement(original, { ref: null });
const automatic = jsx(Item, { ref: first, color: undefined });
const development = jsxDEV(Item, { ref: second, color: "dev" }, undefined, false, undefined, undefined);
export default h("main", null, original, replaced, retained, cleared, automatic, development,
  h("i", null, [original.ref === first, replaced.ref === second, retained.ref === first,
    cleared.ref === null, replaced.key === "original", original.props.color === "blue"].join("|")));
"#,
        )]);
        let built = build_react_ssr(&config).expect("JSX and cloneElement forwarded refs");
        assert_eq!(
            built.rendered_html,
            "<main><b>first:blue:null:original-child</b><b>second:default:null:original-child</b><b>first:default:null:original-child</b><b>null:blue:null:original-child</b><b>first:default:5:child</b><b>second:dev:5:child</b><i>true|true|true|true|true|true</i></main>"
        );
    }

    #[test]
    fn react_ssr_wrapper_default_and_clone_accessors_keep_react_observation_order() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, cloneElement, memo, forwardRef, createRef } from "react";
let defaultsRead = 0;
const Inner = props => h("b", null, props.value + ":" + defaultsRead);
Object.defineProperty(Inner, "defaultProps", { get() {
  defaultsRead += 1;
  return { value: defaultsRead };
} });
const Wrapped = memo(Inner);
let cloneReads = 0;
function Plain(props) { return h("i", null, props.value + ":" + cloneReads); }
const cloned = cloneElement(h(Plain), { get value() {
  cloneReads += 1;
  return cloneReads === 1 ? "first" : "second";
} });
const ref = createRef();
const Forward = forwardRef((props, actualRef) => h("u", null, String(actualRef === ref)));
const inherited = Object.create({ ref: ref, key: "inherited" });
const withInheritedRef = h(Forward, inherited);
export default h("main", null, h(Wrapped), cloned, withInheritedRef,
  h("em", null, withInheritedRef.key));
"#,
        )]);
        let built = build_react_ssr(&config).expect("wrapper defaults and element accessor order");
        assert_eq!(
            built.rendered_html,
            "<main><b>2:2</b><i>second:2</i><u>true</u><em>inherited</em></main>"
        );
    }

    #[test]
    fn react_ssr_invalid_or_recursive_wrappers_fail_without_leaking_render_state() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, memo, forwardRef, useState } from "react";
import { __frankenRenderSsrEntry as render } from "react/jsx-runtime";
const recursive = memo(() => null);
recursive.type = recursive;
let bounded = false;
try { render({ default: recursive }); } catch (error) { bounded = error instanceof RangeError; }
let invalid = false;
try { render({ default: forwardRef(null) }); } catch (error) { invalid = true; }
let forged = false;
try { render({ default: h({ render: () => h("b", null, "forged") }) }); } catch (error) { forged = true; }
const Good = memo(forwardRef((props, ref) => {
  const [value] = useState(7);
  return h("b", null, value + ":" + (ref === null));
}));
const after = JSON.parse(render({ default: Good })).html;
export default h("output", null, [bounded, invalid, forged, after === "<b>7:true</b>"].join("|"));
"#,
        )]);
        let built =
            build_react_ssr(&config).expect("wrapper failure cleanup and bounded recursion");
        assert_eq!(built.rendered_html, "<output>true|true|true|true</output>");
    }

    // Keep the emitted page and its bootstrap coupled, including on the
    // interpreter-only component selection probes below.
    fn append_hydration_page(probe: &mut String, hydration: &ReactHydrationBuild) {
        let payload = hydration
            .index_html
            .split_once(r#"<script id="__FRANKEN_HYDRATION_DATA__" type="application/json">"#)
            .and_then(|(_, tail)| tail.split_once("</script>"))
            .expect("embedded hydration payload")
            .0;
        let attr = hydration
            .index_html
            .split_once("data-franken-hydration-hash=\"")
            .and_then(|(_, tail)| tail.split_once('"'))
            .expect("hydration container hash")
            .0;
        let bootstrap = hydration
            .bootstrap_code
            .lines()
            .filter(|line| !line.starts_with("import "))
            .collect::<Vec<_>>()
            .join("\n")
            .replace("export const ", "const ")
            .replace("export function ", "function ");
        probe.push_str(&bootstrap);
        probe.push_str(&format!(
            r#"
const data = {{ textContent: {} }};
const container = {{ getAttribute(name) {{
  return name === "data-franken-hydration-hash" ? {} : null;
}} }};
const doc = {{ getElementById(id) {{
  if (id === "__FRANKEN_HYDRATION_DATA__") return data;
  return id === "root" ? container : null;
}} }};
"#,
            js_string(payload).unwrap(),
            js_string(attr).unwrap(),
        ));
    }

    #[test]
    fn react_hydration_bootstrap_constructs_wrapped_named_render_instead_of_calling_app() {
        let (_dir, mut config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h, memo, forwardRef, useState } from "react";
const Wrapped = memo(forwardRef(() => {
  const [value] = useState(7);
  return h("b", null, value);
}));
export { Wrapped as render };
export function App() { throw new Error("wrong entry selected"); }
"#,
        )]);
        config
            .externals
            .insert("react".into(), "https://example.test/react.mjs".into());
        config.externals.insert(
            "react-dom/client".into(),
            "https://example.test/react-dom-client.mjs".into(),
        );
        let hydration =
            build_react_hydration(&config).expect("wrapped named-render hydration graph");
        assert_eq!(hydration.ssr.rendered_root_kind, "named_render");
        assert_eq!(hydration.ssr.rendered_html, "<b>7</b>");
        hydration.verify_integrity().unwrap();

        let mut probe = String::from(
            r#"
const document = undefined;
const selected = { marker: "wrapped" };
const entryModule = { render: selected, App: () => { throw new Error("wrong App"); } };
function createElement(type, props) { return { type: type, props: props }; }
let calls = 0;
function hydrateRoot(container, element) { calls++; return element; }
"#,
        );
        append_hydration_page(&mut probe, &hydration);
        probe.push_str(
            r#"
const original = data.textContent;
let rejected = 0;
for (const field of ["schema_version", "container_id", "entry_asset", "bootstrap_asset",
                     "rendered_root_kind", "rendered_element_count"]) {
  const stale = JSON.parse(original);
  stale[field] = null;
  data.textContent = JSON.stringify(stale);
  try { hydrateApplication(doc); } catch (error) {
    if (error.message === "Hydration payload metadata does not match client bootstrap") rejected++;
  }
}
data.textContent = original;
const hydrated = hydrateApplication(doc);
String(hydrated.type === selected && Object.keys(hydrated.props).length === 0 &&
       calls === 1 && rejected === 6);
"#,
        );
        let result = crate::HybridRouter::default()
            .eval(&probe)
            .expect("execute generated hydration bootstrap");
        assert_eq!(result.value, "true");
    }

    #[test]
    fn react_hydration_resolves_existing_local_and_jsx_factories_without_adding_providers() {
        let (_dir, config) = fixture(&[
            (
                "entry.js",
                "import { createElement } from 'react'; export default createElement('b', null, 'local');",
            ),
            (
                "node_modules/react/package.json",
                r#"{"type":"module","exports":"./index.js"}"#,
            ),
            (
                "node_modules/react/index.js",
                "export function createElement(type, props, children) { return { type, props, children }; }",
            ),
        ]);
        let client = build_react_client(&config).expect("captured local React provider");
        let provider = client
            .modules
            .iter()
            .find(|module| module.source_path.ends_with("react/index.js"))
            .unwrap();
        assert_eq!(
            hydration_element_factory(&client),
            Some((format!("./{}", provider.asset_path), "createElement"))
        );
        assert!(!client.import_map.contains_key("react"));

        let (_dir, mut config) = fixture(&[(
            "entry.jsx",
            "export default function App() { return <b>jsx</b>; }",
        )]);
        config.externals.insert(
            "react/jsx-runtime".into(),
            "https://example.test/jsx-runtime.mjs".into(),
        );
        let client = build_react_client(&config).expect("explicit automatic JSX provider");
        assert_eq!(
            hydration_element_factory(&client),
            Some(("react/jsx-runtime".into(), "jsx"))
        );
        assert!(!client.import_map.contains_key("react"));

        let (_dir, config) = fixture(&[
            ("entry.js", "import './cycle.js'; export default 'plain';"),
            ("cycle.js", "import './entry.js'; export const value = 1;"),
        ]);
        let client = build_react_client(&config).expect("cyclic primitive graph needs no provider");
        assert_eq!(hydration_element_factory(&client), None);
    }

    #[test]
    fn react_hydration_uses_entry_jsx_factory_before_another_packages_react_copy() {
        let (_dir, config) = fixture(&[
            (
                "entry.js",
                "import './aaa/deep.js'; import { jsx } from 'react/jsx-runtime'; export default jsx('b', { children: 'entry' });",
            ),
            (
                "node_modules/react/package.json",
                r#"{"type":"module","exports":{"./jsx-runtime":"./jsx-runtime.js"}}"#,
            ),
            (
                "node_modules/react/jsx-runtime.js",
                "export function jsx(type, props) { return { type, props }; }",
            ),
            (
                "aaa/deep.js",
                "import { createElement } from 'react'; export const nested = createElement('i', null, 'nested');",
            ),
            (
                "aaa/node_modules/react/package.json",
                r#"{"type":"module","exports":"./index.js"}"#,
            ),
            (
                "aaa/node_modules/react/index.js",
                "export function createElement(type, props, children) { return { type, props, children }; }",
            ),
        ]);
        let client = build_react_client(&config).expect("two captured runtime providers");
        let entry_runtime = client
            .modules
            .iter()
            .find(|module| module.source_path == "node_modules/react/jsx-runtime.js")
            .unwrap();
        assert_eq!(
            hydration_element_factory(&client),
            Some((format!("./{}", entry_runtime.asset_path), "jsx"))
        );
        assert!(
            client
                .modules
                .iter()
                .any(|module| module.source_path == "aaa/node_modules/react/index.js")
        );
        assert!(client.import_map.is_empty());
    }

    #[test]
    fn react_ssr_class_roots_preserve_defaults_and_pure_component_inheritance() {
        for (export, root_kind) in [
            ("export default Page;", "function_component"),
            ("export { Page as render };", "named_render"),
            ("export { Page as App };", "named_app"),
            ("export default h(Page);", "element"),
            ("export default React.memo(Page);", "function_component"),
        ] {
            let source = r#"
import React from "react";

const h = React.createElement;
class Page extends React.PureComponent {
  constructor(props, context) {
    super(props, context);
    this.state = { value: props.start };
    this.setState({ value: 99 });
  }
  render() {
    return h("b", null, [this.props.label, this.state.value,
      this instanceof React.Component, this instanceof React.PureComponent].join(":"));
  }
}
Page.defaultProps = { label: "class", start: 4 };

__ENTRY_EXPORT__
"#
            .replace("__ENTRY_EXPORT__", export);
            let (_dir, config) = fixture(&[("entry.jsx", &source)]);
            let built = build_react_ssr(&config).expect("native server class component root");
            assert_eq!(built.rendered_root_kind, root_kind, "{export}");
            assert_eq!(built.rendered_html, "<b>class:4:true:true</b>", "{export}");
            built.verify_integrity().unwrap();
        }
    }

    #[test]
    fn react_ssr_class_mount_queues_state_and_skips_client_lifecycle_work() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";

const h = React.createElement;
const trace = [];
class Page extends React.Component {
  constructor(props, context) {
    super(props, context);
    this.state = { value: 1, retained: "keep" };
    this.setState({ value: 99 });
    trace.push("ctor");
  }
  componentWillMount() {
    trace.push("mount:" + this.state.value);
    this.setState({ value: 2 }, () => { throw new Error("server callback ran"); });
    this.setState(function(state, props, context) {
      trace.push("update:" + state.value + ":" + (props === this.props) + ":" +
        (context === this.context) + ":" + arguments.length);
      this.setState({ value: 99 });
      return { value: state.value + 3 };
    });
    this.forceUpdate(() => { throw new Error("server force callback ran"); });
  }
  UNSAFE_componentWillMount() {
    trace.push("unsafe:" + this.state.value);
    this.setState(state => ({ value: state.value * 2 }));
  }
  shouldComponentUpdate() { throw new Error("server update check ran"); }
  componentDidMount() { throw new Error("server did-mount ran"); }
  componentDidUpdate() { throw new Error("server did-update ran"); }
  componentWillUnmount() { throw new Error("server unmount ran"); }
  render() {
    this.setState(() => { throw new Error("render update ran"); });
    this.forceUpdate(() => { throw new Error("render force callback ran"); });
    trace.push("render:" + this.state.value);
    return h("output", { ref: () => { throw new Error("server ref ran"); } },
      this.state.value + ":" + this.state.retained + "|" + trace.join(","));
  }
}

export default h(Page, { ref: () => { throw new Error('server class ref ran'); } });
"#,
        )]);
        let built = build_react_ssr(&config).expect("server class mount semantics");
        assert_eq!(
            built.rendered_html,
            r#"<output>10:keep|ctor,mount:1,unsafe:1,update:2:true:true:3,render:10</output>"#
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_class_state_assignment_and_modern_lifecycles_follow_server_order() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";

const h = React.createElement;
class Assigned extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 1 }; }
  componentWillMount() {
    this.setState({ value: 2 });
    this.state = { value: 10 };
    this.setState(state => ({ value: state.value + 1 }));
  }
  UNSAFE_componentWillMount() { this.setState({ value: 20 }); }
  render() { return h("b", null, this.state.value); }
}
class Derived extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 1, retained: true }; }
  static getDerivedStateFromProps(props, state) {
    if (this !== undefined || arguments.length !== 2 || state.value !== 1) {
      throw new Error("derived state invocation mismatch");
    }
    return { value: props.value + 1 };
  }
  componentWillMount() { throw new Error("derived mount ran"); }
  UNSAFE_componentWillMount() { throw new Error("derived unsafe mount ran"); }
  render() { return h("b", null, this.state.value + ":" + this.state.retained); }
}
class Snapshot extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 1 }; }
  getSnapshotBeforeUpdate() { throw new Error("server snapshot ran"); }
  componentWillMount() { throw new Error("snapshot mount ran"); }
  UNSAFE_componentWillMount() { throw new Error("snapshot unsafe mount ran"); }
  render() { return h("b", null, this.state.value); }
}

export default h("main", null, h(Assigned), h(Derived, { value: 4 }), h(Snapshot));
"#,
        )]);
        let built = build_react_ssr(&config).expect("server class lifecycles semantics");
        assert_eq!(
            built.rendered_html,
            r#"<main><b>10</b><b>5:true</b><b>1</b></main>"#
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_class_and_function_contexts_scope_modern_and_legacy_providers() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";

const h = React.createElement;
const Theme = React.createContext("base");
const validate = () => null;
class LegacyProvider extends React.Component {
  getChildContext() { return { color: this.props.color }; }
  render() { return this.props.children; }
}
LegacyProvider.childContextTypes = { color: validate };
class Read extends React.Component {
  constructor(props, context) {
    super(props, context);
    this.state = { initial: context };
  }
  componentWillMount() {
    this.setState(function(state, props, context) { return { color: context.color }; });
  }
  render() {
    return h("b", null, [this.state.initial, this.context, String(this.state.color)].join(":"));
  }
}
Read.contextType = Theme;
Read.contextTypes = { color: validate };
function LegacyRead(props, context) {
  const [value] = React.useState(context.color);
  return h("i", null, value);
}
LegacyRead.contextTypes = { color: validate };

export default h("main", null,
  h(LegacyProvider, { color: "outer" },
    h(Theme.Provider, { value: "scoped" },
      h(Read), h(LegacyProvider, { color: "inner" }, h(Read)), h(LegacyRead))),
  h(Read));
"#,
        )]);
        let built = build_react_ssr(&config).expect("server class contexts semantics");
        assert_eq!(
            built.rendered_html,
            r#"<main><b>scoped:scoped:outer</b><b>scoped:scoped:inner</b><i>outer</i><b>base:base:undefined</b></main>"#
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_class_base_api_supports_transpiled_subclasses_and_custom_updaters() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";

const h = React.createElement;
const events = [];
const custom = {
  enqueueSetState(instance, update, callback, name) {
    events.push(name + ":" + (instance === injected) + ":" + (update === patch) + ":" + (callback === done));
  },
  enqueueForceUpdate(instance, callback, name) {
    events.push(name + ":" + (instance === injected) + ":" + (callback === done));
  }
};
const patch = { value: 3 };
function done() { throw new Error("unmounted callback ran"); }
const injected = new React.Component({}, {}, custom);
injected.setState(patch, done);
injected.forceUpdate(done);
const plain = new React.Component({});
plain.setState(null);
plain.setState(undefined);
let invalid = false;
try { plain.setState(3); } catch (error) { invalid = true; }
function Transpiled(props, context) {
  React.Component.call(this, props, context);
  this.state = { value: props.value };
}
Transpiled.prototype = Object.create(React.Component.prototype);
Transpiled.prototype.constructor = Transpiled;
Transpiled.prototype.render = function() {
  return h("b", null, this.state.value + ":" + invalid + "|" + events.join(","));
};

export default h(Transpiled, { value: 7 });
"#,
        )]);
        let built = build_react_ssr(&config).expect("server class base_api semantics");
        assert_eq!(
            built.rendered_html,
            r#"<b>7:true|setState:true:true:true,forceUpdate:true:true</b>"#
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_class_errors_restore_context_and_do_not_mount_error_boundaries() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";

const h = React.createElement;
const render = React.__frankenRenderSsrEntry;
const Theme = React.createContext("base");
const validate = () => null;
const failure = new Error("child failed");
let saved;
let lateUpdate = false;
class LegacyProvider extends React.Component {
  getChildContext() { return { color: "leaked" }; }
  render() { return this.props.children; }
}
LegacyProvider.childContextTypes = { color: validate };
class Boundary extends React.Component {
  static getDerivedStateFromError() { throw new Error("server boundary derived state ran"); }
  componentDidCatch() { throw new Error("server error boundary ran"); }
  render() { return this.props.children; }
}
class Boom extends React.Component {
  constructor(props, context) { super(props, context); saved = this; this.state = { value: 1 }; }
  componentWillMount() { this.setState({ value: 2 }); }
  render() { throw failure; }
}
let caught = false;
try {
  render({ default: h(Theme.Provider, { value: "leaked" },
    h(LegacyProvider, null, h(Boundary, null, h(Boom)))) });
} catch (error) { caught = error === failure; }
saved.setState(() => { lateUpdate = true; return { value: 99 }; });
let invalidHook = false;
try { React.useState(0); } catch (error) { invalidHook = true; }
class Good extends React.Component {
  constructor(props, context) { super(props, context); this.state = { value: 7 }; }
  render() { return h("b", null, this.context + ":" + this.state.value); }
}
Good.contextType = Theme;
function LegacyRead(props, context) { return h("i", null, String(context.color)); }
LegacyRead.contextTypes = { color: validate };
const recovered = JSON.parse(render({ default: h("main", null, h(Good), h(LegacyRead)) })).html;

export default h("output", null, [caught, invalidHook, !lateUpdate, saved.state.value === 2, recovered === "<main><b>base:7</b><i>undefined</i></main>"].join("|"));
"#,
        )]);
        let built = build_react_ssr(&config).expect("server class cleanup semantics");
        assert_eq!(
            built.rendered_html,
            r#"<output>true|true|true|true|true</output>"#
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_classes_reject_hooks_and_bound_recursive_rendering() {
        for method in [
            "constructor(props, context) { super(props, context); React.useState(0); } render() { return null; }",
            "componentWillMount() { React.useState(0); } render() { return null; }",
            "render() { React.useState(0); return null; }",
        ] {
            let source = r#"
import React from "react";
class Invalid extends React.Component { __METHOD__ }
export default Invalid;
"#
            .replace("__METHOD__", method);
            let (_dir, config) = fixture(&[("entry.jsx", &source)]);
            let error = build_react_ssr(&config).expect_err("classes cannot call function hooks");
            assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
            assert!(error.message.contains("Invalid hook call"), "{error}");
        }
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
class Recursive extends React.Component {
  render() { return React.createElement(Recursive); }
}
export default Recursive;
"#,
        )]);
        let error =
            build_react_ssr(&config).expect_err("class recursion retains render depth bound");
        assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
        assert!(error.message.contains("maximum element depth"), "{error}");
    }

    #[test]
    fn react_ssr_classes_reject_undeclared_legacy_context_keys() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
class InvalidProvider extends React.Component {
  getChildContext() { return { unexpected: 1 }; }
  render() { return "unreachable"; }
}
InvalidProvider.childContextTypes = { declared: () => null };
export default InvalidProvider;
"#,
        )]);
        let error = build_react_ssr(&config).expect_err("legacy context must declare every key");
        assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
        assert!(
            error.message.contains("undeclared context key unexpected"),
            "{error}"
        );
    }

    #[test]
    fn react_hydration_constructs_class_roots_with_the_existing_factory() {
        let (_dir, mut config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
export default class Page extends React.Component {
  render() { return React.createElement("b", null, "class"); }
}
"#,
        )]);
        config
            .externals
            .insert("react".into(), "https://example.test/react.mjs".into());
        config.externals.insert(
            "react-dom/client".into(),
            "https://example.test/react-dom-client.mjs".into(),
        );
        let hydration = build_react_hydration(&config).expect("class hydration graph");
        assert_eq!(hydration.ssr.rendered_root_kind, "function_component");
        assert_eq!(hydration.ssr.rendered_html, "<b>class</b>");
        hydration.verify_integrity().unwrap();
        let mut probe = String::from(
            r#"
const document = undefined;
class Selected {
  constructor() { throw new Error("bootstrap constructed the component"); }
}
Selected.prototype.isReactComponent = {};
const entryModule = { default: Selected };
function createElement(type, props) { return { type: type, props: props }; }
function hydrateRoot(container, element) { return element; }
"#,
        );
        append_hydration_page(&mut probe, &hydration);
        probe.push_str(
            r#"
const hydrated = hydrateApplication(doc);
String(hydrated.type === Selected && Object.keys(hydrated.props).length === 0);
"#,
        );
        let result = crate::HybridRouter::default()
            .eval(&probe)
            .expect("execute generated class hydration bootstrap");
        assert_eq!(result.value, "true");
    }

    #[test]
    fn react_hydration_refuses_class_invocation_without_an_element_factory() {
        let (_dir, mut config) = fixture(&[(
            "entry.js",
            r#"
function Page() {}
Page.prototype.isReactComponent = {};
Page.prototype.render = function() { return "class"; };
export default Page;
"#,
        )]);
        config.externals.insert(
            "react-dom/client".into(),
            "https://example.test/react-dom-client.mjs".into(),
        );
        let hydration = build_react_hydration(&config).expect("factory-free class handoff");
        assert_eq!(hydration.ssr.rendered_html, "class");
        let mut probe = String::from(
            r#"
const document = undefined;
let invoked = false;
function Selected() { invoked = true; return "wrong"; }
Selected.prototype.isReactComponent = {};
const entryModule = { default: Selected };
function hydrateRoot() { throw new Error("unexpected hydration"); }
"#,
        );
        append_hydration_page(&mut probe, &hydration);
        probe.push_str(
            r#"
let refused = false;
try { hydrateApplication(doc); } catch (error) {
  refused = error.message.indexOf("Class component hydration requires") === 0;
}
String(refused && !invoked);
"#,
        );
        let result = crate::HybridRouter::default()
            .eval(&probe)
            .expect("factory-free class hydration fails before guest invocation");
        assert_eq!(result.value, "true");
    }

    #[test]
    fn react_ssr_children_preserve_empty_positions_and_mapped_key_paths() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
const C = React.Children;
const values = [null, false, [h("i", { key: "a=:b" }), undefined], "x"];
const seen = [];
C.forEach(values, function(child, index) {
  seen.push((child === null ? "null" : React.isValidElement(child) ? "element" : child) + ":" + index);
});
const mapped = C.map(values, function(child, index) {
  return [h("b", { key: "row/" + index }, index), null];
});
export default h("output", null, [
  C.count(values), seen.join(","), mapped.length, mapped.map(child => child.key).join(",")
].join("|"));
"#,
        )]);
        let built = build_react_ssr(&config).expect("React child positions and mapped keys");
        assert_eq!(
            built.rendered_html,
            "<output>5|null:0,null:1,element:2,null:3,x:4|5|.0/.$row/0,.1/.$row/1,.2:$a=0=2b/.$row/2,.2:1/.$row/3,.3/.$row/4</output>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_children_map_nested_multifile_rows() {
        let (_dir, config) = fixture(&[
            (
                "entry.jsx",
                r#"
import React from "react";
import { Rows } from "./rows.jsx";
export default React.createElement(Rows, null, [
  null, React.createElement("strong", { key: "one" }, "A < B"), [false, "tail"]
]);
"#,
            ),
            (
                "rows.jsx",
                r#"
import React from "react";
export function Rows(props) {
  const rows = React.Children.map(props.children, function(child, index) {
    return [React.createElement("li", { key: "row/" + index },
      child === null ? "empty:" + index : child)];
  });
  return React.createElement("ul", { "data-count": React.Children.count(props.children) }, rows);
}
"#,
            ),
        ]);
        let built = build_react_ssr(&config).expect("multi-file React child mapping");
        assert_eq!(
            built.rendered_html,
            "<ul data-count=\"4\"><li>empty:0</li><li><strong>A &lt; B</strong></li><li>empty:2</li><li>tail</li></ul>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_iterable_children_materialize_before_render_and_arrays_capture_length() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
const log = [];
function Item(props) {
  log.push("render:" + props.id);
  return h("li", null, props.id);
}
const iterable = {
  [Symbol.iterator]() {
    log.push("iterator");
    let index = 0;
    return {
      next() {
        log.push("next:" + index);
        return index < 2 ? { value: h(Item, { id: index++ }), done: false } : { done: true };
      }
    };
  }
};
function Trace() { return h("aside", null, log.join(",")); }
const children = [];
function First() {
  children[1] = h("em", null, "changed");
  children.push(h("u", null, "extra"));
  return h("b", null, "first");
}
children.push(h(First), h("em", null, "before"));
export default h("main", null, h("ul", null, iterable), h(Trace), h("section", null, children),
  h("footer", null, new Set([1n, Symbol("ignored"), function() {}, "tail"])));
"#,
        )]);
        let built = build_react_ssr(&config).expect("ordered iterable and array server rendering");
        assert_eq!(
            built.rendered_html,
            "<main><ul><li>0</li><li>1</li></ul><aside>iterator,next:0,next:1,next:2,render:0,render:1</aside><section><b>first</b><em>changed</em></section><footer>tail</footer></main>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_children_reject_invalid_objects_arrays_and_cycles() {
        for (body, expected) in [
            (
                "React.Children.count({ invalid: true });",
                "Objects are not valid as a React child",
            ),
            (
                "React.Children.only([React.createElement('i')]);",
                "React.Children.only expected",
            ),
            (
                "const cycle = []; cycle.push(cycle); React.Children.toArray(cycle);",
                "React.Children traversal exceeded maximum depth",
            ),
        ] {
            let source = r#"
import React from "react";
__BODY__
export default React.createElement("b", null, "unreachable");
"#
            .replace("__BODY__", body);
            let (_dir, config) = fixture(&[("entry.jsx", &source)]);
            let error = build_react_ssr(&config).expect_err("invalid child traversal must fail");
            assert_eq!(error.code, "FE-REACT-SSR-EXECUTION");
            assert!(error.message.contains(expected), "{error}");
        }
    }

    #[test]
    fn react_ssr_adjacent_text_survives_multifile_wrappers_and_host_boundaries() {
        let (_dir, config) = fixture(&[
            (
                "entry.jsx",
                r#"
import React from "react";
import { Inline } from "./text.jsx";
const h = React.createElement;
export default h("main", null, "Hello", null, h(Inline, { name: "Ada & <team>" }), "!",
  h("i"), "after", "host", h("div", { dangerouslySetInnerHTML: { __html: "<b>raw</b>text" } }),
  "tail", "end", h("footer", null, new Set(["a", "b"])));
"#,
            ),
            (
                "text.jsx",
                r#"
import React from "react";
const h = React.createElement;
const Theme = React.createContext("default");
class Name extends React.Component {
  render() { return this.props.name; }
}
export function Inline(props) {
  return h(Theme.Provider, { value: props.name },
    h(React.Fragment, null, " ", h(Theme.Consumer, null, name => h(Name, { name })), false));
}
"#,
            ),
        ]);
        let built = build_react_ssr(&config).expect("React server text and textarea semantics");
        assert_eq!(
            built.rendered_html,
            "<main>Hello<!-- --> <!-- -->Ada &amp; &lt;team&gt;<!-- -->!<i></i>after<!-- -->host<div><b>raw</b>text</div>tail<!-- -->end<footer>a<!-- -->b</footer></main>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_text_state_is_local_and_host_children_are_read_once() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
const html = node => JSON.parse(React.__frankenRenderSsrEntry({ default: node })).html;
const seen = [], props = {};
let childReads = 0;
Object.defineProperty(props, "id", { enumerable: true, get() { seen.push("id"); return "one"; } });
Object.defineProperty(props, "children", { enumerable: true, get() {
  seen.push("children");
  if (++childReads !== 1) { throw new Error("children read more than once"); }
  return ["<", "&"];
} });
const once = html(Object.assign({}, h("div"), { props }));
function Nested() { return html(h("b", null, "x", "y")); }
const nested = html(["a", h(Nested), "c"]);
const failure = {};
function Boom() { throw failure; }
let exact = false;
function Recovered() {
  try { html(["inner", h(Boom)]); } catch (error) { exact = error === failure; }
  return "b";
}
const recovered = html(["a", h(Recovered), "c"]);
const inherited = Object.create({ children: "hidden" });
const hidden = {};
Object.defineProperty(hidden, "children", { value: ["also", "hidden"] });
export default h("output", null, [
  seen.join(","),
  once === '<div id="one">&lt;<!-- -->&amp;</div>',
  nested === 'a<!-- -->&lt;b&gt;x&lt;!-- --&gt;y&lt;/b&gt;<!-- -->c',
  exact && recovered === "a<!-- -->b<!-- -->c",
  html(Object.assign({}, h("div"), { props: inherited })) === "<div></div>",
  html(Object.assign({}, h("div"), { props: hidden })) === "<div></div>",
  html(["a", "b"]) === "a<!-- -->b"
].join("|"));
"#,
        )]);
        let built = build_react_ssr(&config).expect("React server text and textarea semantics");
        assert_eq!(
            built.rendered_html,
            "<output>id,children|true|true|true|true|true|true</output>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_textarea_scalar_values_validation_and_initial_newlines() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
const html = node => JSON.parse(React.__frankenRenderSsrEntry({ default: node })).html;
const refused = element => { try { html(element); return false; } catch (error) { return true; } };
const checks = [
  refused(h("textarea", null, ["a", "b"])),
  refused(h("textarea", { value: "value" }, "child")),
  refused(h("textarea", { defaultValue: "default" }, "child")),
  refused(h("textarea", { value: 0 }, "")),
  refused(h("textarea", { value: Symbol("value") }))
];
const hints = [];
const coercible = { [Symbol.toPrimitive](hint) { hints.push(hint); return "coerced"; } };
checks.push(html(h("textarea", { value: coercible })) === "<textarea>coerced</textarea>");
checks.push(hints.join(",") === "default");
const marker = {};
try { html(h("textarea", { value: { toString() { throw marker; } } })); }
catch (error) { checks.push(error === marker); }
const log = [], dangerousProps = {};
Object.defineProperty(dangerousProps, "dangerouslySetInnerHTML", { enumerable: true, get() {
  log.push("danger");
  return { get __html() { log.push("html"); throw new Error("unexpected raw HTML read"); } };
} });
Object.defineProperty(dangerousProps, "children", { enumerable: true, get() {
  log.push("children"); return "child";
} });
checks.push(refused(Object.assign({}, h("textarea"), { props: dangerousProps })));
checks.push(log.join(",") === "danger");
export default h("section", null,
  h("textarea", { defaultValue: "<&>" }),
  h("textarea", null, "\nline"),
  h("textarea", null, { toString() { return "\nchild"; } }),
  h("textarea", { value: { toString() { return "\nprop"; } } }),
  h("textarea", null, [["a", "b"]]),
  h("pre", null, "\npre"), h("listing", null, "\nlisting"),
  h("pre", { dangerouslySetInnerHTML: { __html: "\nraw" } }),
  h("listing", { dangerouslySetInnerHTML: { __html: "\nraw" } }),
  h("aside", null, checks.join("|")));
"#,
        )]);
        let built = build_react_ssr(&config).expect("React server text and textarea semantics");
        assert_eq!(
            built.rendered_html,
            "<section><textarea>&lt;&amp;&gt;</textarea><textarea>\n\nline</textarea><textarea>\n\nchild</textarea><textarea>\nprop</textarea><textarea>a,b</textarea><pre>\n\npre</pre><listing>\n\nlisting</listing><pre>\n\nraw</pre><listing>\n\nraw</listing><aside>true|true|true|true|true|true|true|true|true|true</aside></section>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_hydration_preserves_and_authenticates_adjacent_text_boundaries() {
        let (_dir, mut config) = fixture(&[(
            "entry.jsx",
            r#"
export default function Page() {
  const suffix = "world";
  return <p>Hello{" "}{suffix}{null}{0}</p>;
}
"#,
        )]);
        config.externals.insert(
            "react/jsx-runtime".into(),
            "https://example.test/react-jsx-runtime.mjs".into(),
        );
        config.externals.insert(
            "react-dom/client".into(),
            "https://example.test/react-dom-client.mjs".into(),
        );
        let hydration = build_react_hydration(&config).expect("hydration with adjacent text");
        assert_eq!(
            hydration.ssr.rendered_html,
            "<p>Hello<!-- --> <!-- -->world<!-- -->0</p>"
        );
        assert!(hydration.index_html.contains(&format!(
            "<div id=\"root\" data-franken-hydration-hash=\"{}\">{}</div>",
            hydration.hydration_hash.to_hex(),
            hydration.ssr.rendered_html
        )));
        hydration.verify_integrity().unwrap();
        let mut tampered = hydration;
        tampered.ssr.rendered_html = tampered.ssr.rendered_html.replace("<!-- -->", "");
        assert!(tampered.verify_integrity().is_err());
    }
    #[test]
    fn react_ssr_omits_ordinary_event_handlers_and_reserved_dom_props() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h } from "react";
const omitted = { toString() { throw new Error("omitted prop must not be coerced"); } };
export default h("main", {
  onClick: omitted, innerHTML: omitted, defaultValue: omitted,
  defaultChecked: omitted, suppressHydrationWarning: "yes",
  suppressContentEditableWarning: "yes", id: "safe", on: "kept"
},
  h("img", { src: "/avatar.png", onError: "alert(1)", ONCLICK: "alert(2)", OnLoad: "alert(3)" }),
  h("button", { onClick() { throw new Error("server event"); }, disabled: 1 }, "ok"),
  h("span", { "data-note": '"><&', "aria-hidden": false, title: Symbol("private") }, "safe")
);
"#,
        )]);
        let built = build_react_ssr(&config).expect("native SSR DOM attribute semantics");
        assert_eq!(
            built.rendered_html,
            "<main id=\"safe\" on=\"kept\"><img src=\"/avatar.png\"/><button disabled=\"\">ok</button><span data-note=\"&quot;&gt;&lt;&amp;\" aria-hidden=\"false\">safe</span></main>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_serializes_dom_attribute_value_kinds() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h } from "react";
export default h("section", {
  hidden: "false", contentEditable: false, draggable: true, spellCheck: false,
  "data-ready": true, "aria-pressed": false
},
  h("a", { download: true, capture: "user", href: "/file" }, "get"),
  h("button", { disabled: "", autoFocus: 0, required: NaN, download: false }, "ready"),
  h("input", { disabled: {}, readOnly: 1, value: false }),
  h("col", { span: 0 }),
  h("td", { rowSpan: 0 }),
  h("meter", { start: NaN, size: -1, rows: "2", cols: 1 }),
  h("label", { htmlFor: "field", className: "caption", tabIndex: 0 }, "name")
);
"#,
        )]);
        let built = build_react_ssr(&config).expect("native SSR DOM attribute semantics");
        assert_eq!(
            built.rendered_html,
            "<section hidden=\"\" contenteditable=\"false\" draggable=\"true\" spellcheck=\"false\" data-ready=\"true\" aria-pressed=\"false\"><a download=\"\" capture=\"user\" href=\"/file\">get</a><button>ready</button><input disabled=\"\" readonly=\"\" value=\"false\"/><col/><td rowspan=\"0\"></td><meter rows=\"2\" cols=\"1\"></meter><label for=\"field\" class=\"caption\" tabindex=\"0\">name</label></section>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_preserves_custom_attributes_without_bypassing_special_tag_rules() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h } from "react";
export default h("section", null,
  h("x-control", {
    className: "custom", disabled: false, checked: true, onClick: "customEvent()",
    defaultValue: "initial", suppressHydrationWarning: "ignored", title: Symbol("omit")
  }),
  h("button", { is: "x-button", onClick: "customClick()", disabled: false }, "custom"),
  h("img", { is: "x-image", onError: "forbidden()", alt: "safe" }),
  h("font-face", { onLoad: "forbidden()", "data-name": "font" }),
  h("keygen", { onFocus: "forbidden()" }),
  h("constructor", { constructor: "own", toString: "text" })
);
"#,
        )]);
        let built = build_react_ssr(&config).expect("native SSR DOM attribute semantics");
        assert_eq!(
            built.rendered_html,
            "<section><x-control className=\"custom\" disabled=\"false\" checked=\"true\" onClick=\"customEvent()\" defaultValue=\"initial\"></x-control><button is=\"x-button\" onClick=\"customClick()\" disabled=\"false\">custom</button><img is=\"x-image\" alt=\"safe\"/><font-face data-name=\"font\"></font-face><keygen/><constructor constructor=\"own\" toString=\"text\"></constructor></section>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_attribute_coercion_uses_default_hint_and_preserves_failures() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import { createElement as h } from "react";
import { __frankenRenderSsrEntry } from "react/jsx-runtime";
const html = node => JSON.parse(__frankenRenderSsrEntry({ default: node })).html;
const hints = [];
const value = { [Symbol.toPrimitive](hint) { hints.push(hint); return "<&"; } };
const rendered = html(h("div", { "data-value": value }));
const marker = {};
let preserved = false;
try {
  html(h("div", { title: { [Symbol.toPrimitive]() { throw marker; } } }));
} catch (error) {
  preserved = error === marker;
}
let invalidStyleRejected = false;
try {
  html(h("div", { style: Symbol("not a style object") }));
} catch (error) {
  invalidStyleRejected = error instanceof TypeError;
}
const numericHints = [];
const numeric = { [Symbol.toPrimitive](hint) {
  numericHints.push(hint);
  return numericHints.length === 1 ? 2 : NaN;
} };
const numericHtml = html(h("col", { span: numeric }));
export default h("p", null,
  rendered + "|" + hints.join(",") + "|" + preserved + "|" +
  numericHtml + "|" + numericHints.join(",") + "|" + invalidStyleRejected
);
"#,
        )]);
        let built = build_react_ssr(&config).expect("native SSR DOM attribute semantics");
        assert_eq!(
            built.rendered_html,
            "<p>&lt;div data-value=&quot;&amp;lt;&amp;amp;&quot;&gt;&lt;/div&gt;|default|true|&lt;col/&gt;|number,number|true</p>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_inputs_preserve_controlled_and_default_initial_state() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
export default h("form", null,
  h("input", { defaultValue: "<&>\"'", defaultChecked: true, name: "seed", type: "checkbox" }),
  h("input", { defaultValue: "old", value: "", defaultChecked: true, checked: false, name: "empty" }),
  h("input", { value: 0, defaultValue: 9, checked: 1, defaultChecked: false, type: "number" }),
  h("input", { value: null, defaultValue: false, checked: null, defaultChecked: "present" }),
  h("input", { value: Symbol("ignored"), defaultValue: "unused", checked: function() {}, defaultChecked: true }),
  h("input", { value: [1, 2], checked: 0, defaultChecked: true, disabled: 1 }));
"#,
        )]);
        let built = build_react_ssr(&config).expect("React server form state");
        assert_eq!(
            built.rendered_html,
            "<form><input name=\"seed\" type=\"checkbox\" checked=\"\" value=\"&lt;&amp;&gt;&quot;&#x27;\"/><input name=\"empty\" value=\"\"/><input type=\"number\" checked=\"\" value=\"0\"/><input checked=\"\" value=\"false\"/><input/><input disabled=\"\" value=\"1,2\"/></form>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_ssr_selects_apply_values_through_components_and_option_groups() {
        let (_dir, config) = fixture(&[
            (
                "entry.jsx",
                r#"
import React from "react";
import { Choices } from "./choices.jsx";
const h = React.createElement;
export default h("form", null,
  h("select", { name: "single", value: 2, defaultValue: 1 }, h(Choices)),
  h("select", { name: "multiple", multiple: true, defaultValue: ["1", "3"] }, h(Choices)),
  h("select", { name: "text", value: "A&B" },
    h("option", null, "A&B"), h("option", { value: "x", selected: true }, "X")),
  h("select", { name: "empty", value: "", defaultValue: "fallback" },
    h("option", { value: "" }, "Empty"), h("option", { value: "fallback" }, "Fallback")),
  h("select", { name: "boolean", value: false },
    h("option", { value: false }, "No"), h("option", { value: true }, "Yes")),
  h("option", { selected: 1, value: 0 }, "Outside"));
"#,
            ),
            (
                "choices.jsx",
                r#"
import React from "react";
const h = React.createElement;
export function Choices() {
  return h("optgroup", { label: "Choices" },
    h("option", { value: 1 }, "One"),
    h("option", { value: 2 }, "Two"),
    h("option", { value: 3, selected: true }, "Three"));
}
"#,
            ),
        ]);
        let built = build_react_ssr(&config).expect("React server form state");
        assert_eq!(
            built.rendered_html,
            "<form><select name=\"single\"><optgroup label=\"Choices\"><option value=\"1\">One</option><option value=\"2\" selected=\"\">Two</option><option value=\"3\">Three</option></optgroup></select><select name=\"multiple\" multiple=\"\"><optgroup label=\"Choices\"><option value=\"1\" selected=\"\">One</option><option value=\"2\">Two</option><option value=\"3\" selected=\"\">Three</option></optgroup></select><select name=\"text\"><option selected=\"\">A&amp;B</option><option value=\"x\">X</option></select><select name=\"empty\"><option value=\"\" selected=\"\">Empty</option><option value=\"fallback\">Fallback</option></select><select name=\"boolean\"><option value=\"false\" selected=\"\">No</option><option value=\"true\">Yes</option></select><option value=\"0\" selected=\"\">Outside</option></form>"
        );
        built.verify_integrity().unwrap();
        assert_eq!(built, build_react_ssr(&config).unwrap());
    }

    #[test]
    fn react_ssr_form_selection_preserves_coercion_order_and_nested_render_isolation() {
        let (_dir, config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
const html = node => JSON.parse(React.__frankenRenderSsrEntry({ default: node })).html;
const checks = [];
let laterRead = false;
const invalidInput = { children: false };
Object.defineProperty(invalidInput, "value", { enumerable: true, get() { laterRead = true; return "late"; } });
try { html(Object.assign({}, h("input"), { props: invalidInput })); }
catch (error) { checks.push(error instanceof TypeError && !laterRead); }
let rawRead = false;
try { html(h("input", { dangerouslySetInnerHTML: { get __html() { rawRead = true; return "late"; } } })); }
catch (error) { checks.push(error instanceof TypeError && !rawRead); }

let reads = 0;
const selectedProps = { children: h("option", { value: "two" }, "Two") };
Object.defineProperty(selectedProps, "value", { enumerable: true, get() { reads++; return reads === 1 ? "one" : "two"; } });
checks.push(html(Object.assign({}, h("select"), { props: selectedProps })) ===
  '<select><option value="two" selected="">Two</option></select>' && reads === 3);
let hiddenReads = 0;
const hiddenProps = { children: h("option", { value: "hidden" }, "Hidden") };
Object.defineProperty(hiddenProps, "value", { get() { hiddenReads++; return "hidden"; } });
checks.push(html(Object.assign({}, h("select"), { props: hiddenProps })) ===
  '<select><option value="hidden" selected="">Hidden</option></select>' && hiddenReads === 2);

const log = [];
const selectedValue = { [Symbol.toPrimitive](hint) { log.push("select:" + hint); return "x"; } };
const optionValue = { [Symbol.toPrimitive](hint) { log.push("option:" + hint); return "x"; } };
checks.push(html(h("select", { value: selectedValue }, h("option", { value: optionValue }, "X"))) ===
  '<select><option value="x" selected="">X</option></select>');
checks.push(log.join(",") === "option:default,option:default,select:default");
checks.push(html(h("select", { value: "AB0" }, h("option", null, ["A", null, ["B", false, 0]]))).includes('<option selected="">'));

const marker = {};
try { html(h("select", { value: { toString() { throw marker; } } }, h("option", { value: "x" }, "X"))); }
catch (error) { checks.push(error === marker); }
checks.push(html(h("option", { value: "x" }, "Outside")) === '<option value="x">Outside</option>');

function NestedRoot() {
  const isolated = html(h("option", { value: "outer" }, "Independent"));
  return h("option", { value: "outer" },
    isolated === '<option value="outer">Independent</option>' ? "Isolated" : "Leaked");
}
checks.push(html(h("select", { value: "outer" },
  h("select", { value: "inner" }, h("option", { value: "inner" }, "Inner")),
  h("svg", null, h("option", { value: "outer" }, "SVG")),
  h(NestedRoot))) === '<select><select><option value="inner" selected="">Inner</option></select><svg><option value="outer">SVG</option></svg><option value="outer" selected="">Isolated</option></select>');
export default h("output", null, checks.join("|"));
"#,
        )]);
        let built = build_react_ssr(&config).expect("React server form state");
        assert_eq!(
            built.rendered_html,
            "<output>true|true|true|true|true|true|true|true|true|true</output>"
        );
        built.verify_integrity().unwrap();
    }

    #[test]
    fn react_hydration_preserves_controlled_form_state_and_rejects_selected_tamper() {
        let (_dir, mut config) = fixture(&[(
            "entry.jsx",
            r#"
import React from "react";
const h = React.createElement;
export default function Form() {
  return h("form", null,
    h("input", { name: "message", defaultValue: "<&>" }),
    h("select", { name: "choice", defaultValue: "b" },
      h("option", { value: "a" }, "A"),
      h("option", { value: "b" }, "B")));
}
"#,
        )]);
        config
            .externals
            .insert("react".into(), "https://example.test/react.mjs".into());
        config.externals.insert(
            "react-dom/client".into(),
            "https://example.test/react-dom-client.mjs".into(),
        );
        let hydration = build_react_hydration(&config).expect("hydration with initialized forms");
        assert_eq!(
            hydration.ssr.rendered_html,
            "<form><input name=\"message\" value=\"&lt;&amp;&gt;\"/><select name=\"choice\"><option value=\"a\">A</option><option value=\"b\" selected=\"\">B</option></select></form>"
        );
        assert!(hydration.index_html.contains(&hydration.ssr.rendered_html));
        hydration.verify_integrity().unwrap();
        let mut tampered = hydration;
        tampered.ssr.rendered_html = tampered.ssr.rendered_html.replace(" selected=\"\"", "");
        assert!(tampered.verify_integrity().is_err());
    }
}
