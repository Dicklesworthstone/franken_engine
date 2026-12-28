//! Node's CommonJS package resolution for bare `require` specifiers
//! (bd-4dme3): the `node_modules` walk-up inside the module root, package.json
//! `exports` (subpaths, `*` patterns, and built-in plus embedder-selected
//! conditions) and `main`, JSON modules, and core-module precedence.
//!
//! Every path this resolves is still canonicalized and bounded by the module
//! root in `canonicalize_module_candidate` before it is read.

use super::*;

/// Node's core module names (`require('module').builtinModules`). A bare
/// `require` of one never resolves from `node_modules`: in Node the core
/// module wins even when a package of the same name is installed.
const NODE_CORE_MODULE_NAMES: &[&str] = &[
    "assert",
    "assert/strict",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "dns/promises",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "inspector/promises",
    "module",
    "net",
    "os",
    "path",
    "path/posix",
    "path/win32",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "readline/promises",
    "repl",
    "stream",
    "stream/consumers",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

/// A Node core module specifier (`fs`, `node:fs`): no package lookup, no
/// runtime module object; its recognized call forms are lowered instead.
pub(crate) fn is_node_core_module_specifier(specifier: &str) -> bool {
    specifier.starts_with("node:") || NODE_CORE_MODULE_NAMES.contains(&specifier)
}

/// A `node:` specifier that names no module of Node: neither one of the names
/// above, nor one that needs the prefix, nor an old internal one.
pub(super) fn names_no_core_module(specifier: &str) -> bool {
    specifier.strip_prefix("node:").is_some_and(|name| {
        !NODE_CORE_MODULE_NAMES.contains(&name)
            && !["sea", "sqlite", "test", "test/reporters"].contains(&name)
            && !name.starts_with('_')
    })
}

/// The Node profile and load style occupy two slots. Matching also recognizes
/// the Node profile's built-in keywords, without growing the condition list.
pub(super) const REQUIRE_EXPORT_CONDITIONS: &[&str] = &["node", "require"];

/// Conditions an ES module `import` matches (bd-mgfhs); `default` as well.
pub(super) const IMPORT_EXPORT_CONDITIONS: &[&str] = &["node", "import"];

fn package_condition_matches(condition: &str, conditions: &[&str]) -> bool {
    // Both Node loaders match these branches in package.json order. This
    // selects a path, not execution authority: .node files still fail at
    // admission, and require must reject a graph with top-level await.
    condition == "default"
        || conditions.contains(&condition)
        || (matches!(condition, "module-sync" | "node-addons") && conditions.contains(&"node"))
}

/// PACKAGE_RESOLVE selects one package and exact subpaths. The legacy
/// CommonJS search may probe extensions/directories and keep walking upward.
/// Private imports use PACKAGE_RESOLVE even when their caller is `require`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PackageLookupMode {
    CommonJs(NodeBuiltinTarget),
    PackageUrl,
    /// An external target of a CommonJS imports map. It uses exact package
    /// URLs but reports a missing file against the original imports map.
    CommonJsImport,
    /// Offline browser builds select import/browser conditions and may use
    /// the conventional ESM `module` entry when no exports map exists.
    BrowserEsm,
    /// Browser CommonJS factories select require/browser conditions without
    /// acquiring any Node provider or ambient module search path.
    BrowserCommonJs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BrowserModuleFormat {
    /// No explicit package or extension contract; the build checks syntax.
    Unspecified,
    EsModule,
    CommonJs,
    /// Local .js inputs may still declare ESM syntax under a CommonJS scope,
    /// as supported by the client compiler before package capture. Explicit
    /// package targets and .cjs extensions use CommonJs instead.
    CommonJsFallback,
}

pub(crate) struct BrowserPackageTarget {
    pub path: PathBuf,
    pub format: BrowserModuleFormat,
}

/// Package resolution can select a native provider as well as a source file.
/// Keep that distinction until the loader applies the provider's capabilities;
/// a core-module name must never be canonicalized or opened as a filesystem path.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum ModuleResolutionTarget {
    File(PathBuf),
    Native(NativeBuiltinModule),
}

#[cfg(test)]
impl From<PathBuf> for ModuleResolutionTarget {
    fn from(path: PathBuf) -> Self {
        Self::File(path)
    }
}

#[cfg(test)]
impl ModuleResolutionTarget {
    fn canonicalize(&self) -> std::io::Result<PathBuf> {
        match self {
            Self::File(path) => path.canonicalize(),
            Self::Native(module) => Err(std::io::Error::other(format!(
                "expected resolved file path, got native builtin {module:?}"
            ))),
        }
    }
}

/// Largest package.json the resolver reads.
pub(crate) const MAX_PACKAGE_MANIFEST_BYTES: u64 = 1 << 20;

/// A package.json `exports` value with object keys kept in document order.
/// Condition precedence is the order the package author wrote, which a
/// sorted map would lose.
#[derive(Debug, Clone, PartialEq)]
enum PackageExports {
    Target(String),
    Alternatives(Vec<PackageExports>),
    Map(Vec<(String, PackageExports)>),
    Null,
    Invalid,
}

impl<'de> Deserialize<'de> for PackageExports {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ExportsVisitor;

        impl<'de> serde::de::Visitor<'de> for ExportsVisitor {
            type Value = PackageExports;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a package.json exports value")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(PackageExports::Target(value.to_string()))
            }

            fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
                Ok(PackageExports::Null)
            }

            fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
                Ok(PackageExports::Invalid)
            }

            fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
                Ok(PackageExports::Invalid)
            }

            fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
                Ok(PackageExports::Invalid)
            }

            fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
                Ok(PackageExports::Invalid)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut alternatives = Vec::new();
                while let Some(alternative) = seq.next_element()? {
                    alternatives.push(alternative);
                }
                Ok(PackageExports::Alternatives(alternatives))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<Self::Value, A::Error> {
                let mut entries: Vec<(String, PackageExports)> = Vec::new();
                let mut positions = BTreeMap::<String, usize>::new();
                while let Some((key, value)) = map.next_entry::<String, PackageExports>()? {
                    // JSON.parse replaces duplicate properties without moving
                    // their original insertion position. Keeping both entries
                    // selected the FIRST value, while sorting keys or moving a
                    // replacement to the end changes conditional precedence.
                    if let Some(&position) = positions.get(&key) {
                        entries[position].1 = value;
                    } else {
                        positions.insert(key.clone(), entries.len());
                        entries.push((key, value));
                    }
                }
                Ok(PackageExports::Map(entries))
            }
        }

        deserializer.deserialize_any(ExportsVisitor)
    }
}

/// The package.json fields CommonJS resolution reads. `exports: null` is
/// absent, as in Node.
#[derive(Debug, Clone, Default, Deserialize)]
pub(crate) struct PackageManifest {
    #[serde(default)]
    name: Option<serde_json::Value>,
    #[serde(default)]
    main: Option<serde_json::Value>,
    #[serde(default)]
    module: Option<serde_json::Value>,
    #[serde(default)]
    exports: Option<PackageExports>,
    #[serde(default)]
    imports: Option<PackageExports>,
    #[serde(default, rename = "type")]
    module_type: Option<serde_json::Value>,
}

impl PackageManifest {
    /// Parse the same bounded, ordered metadata for execution and client
    /// builds. The caller owns path confinement, capture, and byte accounting.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PACKAGE_MANIFEST_BYTES {
            return Err(format!(
                "package.json exceeds {MAX_PACKAGE_MANIFEST_BYTES} bytes"
            ));
        }
        let json = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        // The derived struct deserializer also accepts positional arrays.
        // A package scope must be described by a JSON object.
        if json.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
            return Err("expected a package.json object".to_string());
        }
        serde_json::from_slice(json).map_err(|error| error.to_string())
    }

    fn module(&self) -> Option<&str> {
        self.module
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .filter(|entry| !entry.is_empty())
    }

    fn main(&self) -> Option<&str> {
        self.main
            .as_ref()
            .and_then(serde_json::Value::as_str)
            .filter(|main| !main.is_empty())
    }

    pub(crate) fn browser_format(&self) -> BrowserModuleFormat {
        match self
            .module_type
            .as_ref()
            .and_then(serde_json::Value::as_str)
        {
            Some("module") => BrowserModuleFormat::EsModule,
            Some("commonjs") => BrowserModuleFormat::CommonJs,
            _ => BrowserModuleFormat::Unspecified,
        }
    }
}

/// How one `exports` target resolved. Node distinguishes an explicit `null`
/// (the subpath is excluded; stop) from no matching condition (try the next).
#[derive(Debug, PartialEq, Eq)]
enum ExportsTargetResolution<T = PathBuf> {
    Found(T),
    Package(String),
    Excluded,
    NoMatch,
}

/// Only an invalid TARGET is recoverable by an alternatives array. Invalid
/// configuration and invalid requested subpaths must propagate through every
/// enclosing array, rather than selecting an unrelated fallback module.
#[derive(Debug, PartialEq, Eq)]
enum PackageTargetError {
    Target(String),
    Configuration(String),
    Specifier(String),
}

impl From<PackageTargetError> for ModuleResolutionFailureReason {
    fn from(error: PackageTargetError) -> Self {
        match error {
            PackageTargetError::Target(detail) => Self::InvalidPackageTarget(detail),
            PackageTargetError::Configuration(detail) => Self::InvalidPackageConfig(detail),
            PackageTargetError::Specifier(detail) => Self::InvalidPackageSpecifier(detail),
        }
    }
}

impl fmt::Display for PackageTargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (code, detail) = match self {
            Self::Target(detail) => ("ERR_INVALID_PACKAGE_TARGET", detail),
            Self::Configuration(detail) => ("ERR_INVALID_PACKAGE_CONFIG", detail),
            Self::Specifier(detail) => ("ERR_INVALID_MODULE_SPECIFIER", detail),
        };
        write!(formatter, "{code}: {detail}")
    }
}

#[cfg(test)]
fn read_package_manifest(dir: &Path) -> Result<Option<PackageManifest>, String> {
    let path = dir.join("package.json");
    if !path.is_file() {
        return Ok(None);
    }
    read_package_manifest_file(&path, |_| Ok(()))
        .map(Some)
        .map_err(|reason| reason.to_string())
}

/// Read the already-selected manifest, without rebuilding its lexical path.
/// The runtime resolver passes a containment-checked canonical path here.
fn read_package_manifest_file(
    path: &Path,
    observe: impl FnOnce(&[u8]) -> Result<(), String>,
) -> Result<PackageManifest, ModuleResolutionFailureReason> {
    let read_error = |error| {
        ModuleResolutionFailureReason::Other(format!("failed to read {}: {error}", path.display()))
    };
    let file = fs::File::open(path).map_err(read_error)?;
    let mut bytes = Vec::new();
    file.take(MAX_PACKAGE_MANIFEST_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(read_error)?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_PACKAGE_MANIFEST_BYTES {
        return Err(ModuleResolutionFailureReason::Other(format!(
            "{} exceeds {MAX_PACKAGE_MANIFEST_BYTES} bytes",
            path.display()
        )));
    }
    observe(&bytes).map_err(ModuleResolutionFailureReason::Other)?;
    // Node accepts one UTF-8 BOM at the start of package.json. Charge it to
    // the existing byte limit before stripping it; do not trim malformed JSON
    // or accept a second/interior BOM as whitespace.
    PackageManifest::from_bytes(&bytes).map_err(|error| {
        ModuleResolutionFailureReason::InvalidPackageConfig(format!(
            "invalid {}: {error}",
            path.display()
        ))
    })
}

/// Split a bare specifier into its package name (`name` or `@scope/name`)
/// and the remaining subpath (empty or starting with `/`). `None` for a name
/// Node rejects.
fn split_package_specifier(specifier: &str) -> Option<(&str, &str)> {
    let name_end = if specifier.starts_with('@') {
        let scope_end = specifier.find('/')?;
        specifier[scope_end + 1..]
            .find('/')
            .map_or(specifier.len(), |offset| scope_end + 1 + offset)
    } else {
        specifier.find('/').unwrap_or(specifier.len())
    };
    let (name, subpath) = specifier.split_at(name_end);
    if name.is_empty()
        || name.starts_with('.')
        || name.ends_with('/')
        || name.contains('\\')
        || name.contains('%')
    {
        return None;
    }
    Some((name, subpath))
}

/// Node's PATTERN_KEY_COMPARE: the key with the longer text before `*` wins,
/// then the longer key.
fn pattern_key_precedes(candidate: &str, incumbent: &str) -> bool {
    let base = |key: &str| key.find('*').map_or(key.len(), |star| star + 1);
    match base(candidate).cmp(&base(incumbent)) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => candidate.len() > incumbent.len(),
    }
}

/// Shared exact/pattern selection for package imports and exports. Lifetimes
/// distinguish a borrowed manifest target from a capture in the request.
fn package_mapping_target<'a, 'b>(
    entries: &'a [(String, PackageExports)],
    subpath: &'b str,
) -> Option<(&'a PackageExports, Option<&'b str>)> {
    let exact = entries
        .iter()
        .find(|(key, _)| key == subpath && !key.contains('*'));
    if let Some((_, target)) = exact {
        return Some((target, None));
    }
    let mut best: Option<(&str, &PackageExports, &str)> = None;
    for (key, target) in entries {
        let Some(star) = key.find('*') else {
            continue;
        };
        let (prefix, suffix) = (&key[..star], &key[star + 1..]);
        if suffix.contains('*')
            || !subpath.starts_with(prefix)
            || subpath == prefix
            || !(suffix.is_empty() || (subpath.ends_with(suffix) && subpath.len() >= key.len()))
        {
            continue;
        }
        if best.is_none_or(|(best_key, ..)| pattern_key_precedes(key, best_key)) {
            best = Some((
                key,
                target,
                &subpath[prefix.len()..subpath.len() - suffix.len()],
            ));
        }
    }
    best.map(|(_, target, capture)| (target, Some(capture)))
}

/// Node's PACKAGE_EXPORTS_RESOLVE for a CommonJS `require`: map `subpath`
/// (`.` or `./x`) through `exports` to a path inside `package_dir`.
fn resolve_package_exports(
    package_dir: &Path,
    subpath: &str,
    exports: &PackageExports,
    conditions: &[&str],
) -> Result<PathBuf, ModuleResolutionFailureReason> {
    resolve_package_exports_with(
        package_dir,
        subpath,
        exports,
        conditions,
        &checked_package_relative_target,
    )
}

fn resolve_package_exports_with<T>(
    package_dir: &Path,
    subpath: &str,
    exports: &PackageExports,
    conditions: &[&str],
    materialize: &impl Fn(&Path, &str) -> Result<T, PackageTargetError>,
) -> Result<T, ModuleResolutionFailureReason> {
    let subpath_entries = match exports {
        PackageExports::Map(entries) if entries.iter().any(|(key, _)| key.starts_with('.')) => {
            if entries.iter().any(|(key, _)| !key.starts_with('.')) {
                return Err(ModuleResolutionFailureReason::InvalidPackageConfig(
                    "mixes subpath keys and condition keys in \"exports\"".to_string(),
                ));
            }
            Some(entries)
        }
        _ => None,
    };
    let (target, pattern_match) = match subpath_entries {
        None if subpath == "." => (exports, None),
        None => return Err(ModuleResolutionFailureReason::PackagePathNotExported),
        Some(entries) => package_mapping_target(entries, subpath)
            .ok_or(ModuleResolutionFailureReason::PackagePathNotExported)?,
    };
    match resolve_package_target_with(
        package_dir,
        target,
        pattern_match,
        false,
        conditions,
        materialize,
    )? {
        ExportsTargetResolution::Found(path) => Ok(path),
        ExportsTargetResolution::Package(_)
        | ExportsTargetResolution::Excluded
        | ExportsTargetResolution::NoMatch => {
            Err(ModuleResolutionFailureReason::PackagePathNotExported)
        }
    }
}

/// Node's PACKAGE_TARGET_RESOLVE with the given conditions (CommonJS
/// `require` or ES module `import`).
#[cfg(test)]
fn resolve_package_target(
    package_dir: &Path,
    target: &PackageExports,
    pattern_match: Option<&str>,
    imports: bool,
    conditions: &[&str],
) -> Result<ExportsTargetResolution, PackageTargetError> {
    resolve_package_target_with(
        package_dir,
        target,
        pattern_match,
        imports,
        conditions,
        &checked_package_relative_target,
    )
}

fn resolve_package_target_with<T>(
    package_dir: &Path,
    target: &PackageExports,
    pattern_match: Option<&str>,
    imports: bool,
    conditions: &[&str],
    materialize: &impl Fn(&Path, &str) -> Result<T, PackageTargetError>,
) -> Result<ExportsTargetResolution<T>, PackageTargetError> {
    match target {
        PackageExports::Target(target) => {
            if let Some(relative) = target.strip_prefix("./") {
                // Validate the target BEFORE replacing '*'. A bad target may
                // select another array entry; a bad capture may not. Check the
                // capture independently even if the target ignores it or only
                // uses it in a query/fragment: appending '.js' must not disguise
                // a forbidden '.' or 'node_modules' capture as a valid name.
                if has_forbidden_package_segment(relative) {
                    return Err(PackageTargetError::Target(format!(
                        "has an invalid or escaping package target `{target}`"
                    )));
                }
                let Some(capture) = pattern_match else {
                    return materialize(package_dir, relative).map(ExportsTargetResolution::Found);
                };
                if has_forbidden_package_segment(capture) {
                    return Err(PackageTargetError::Specifier(format!(
                        "invalid package pattern subpath `{capture}`"
                    )));
                }
                // Materialize only AFTER substitution. A legal pattern may
                // split a percent escape across its '*' ("./%*", "61.cjs").
                // Traversal assembled across that boundary is still refused
                // by the final package-relative check, without array fallback.
                return materialize(package_dir, &relative.replace('*', capture))
                    .map_err(|error| match error {
                        PackageTargetError::Target(detail) => PackageTargetError::Specifier(detail),
                        other => other,
                    })
                    .map(ExportsTargetResolution::Found);
            }
            let expanded = match pattern_match {
                Some(capture) => target.replace('*', capture),
                None => target.to_string(),
            };
            // Private imports may redirect to another package, but not to an
            // absolute path, a URL, or a relative path outside this package.
            // A missing selected package/file does not select another entry.
            if imports
                && !expanded.starts_with(['/', '.'])
                && !expanded.contains([':', '\\'])
                && split_package_specifier(&expanded).is_some()
            {
                return Ok(ExportsTargetResolution::Package(expanded));
            }
            Err(PackageTargetError::Target(format!(
                "has an invalid package target `{expanded}`"
            )))
        }
        PackageExports::Null => Ok(ExportsTargetResolution::Excluded),
        PackageExports::Invalid => Err(PackageTargetError::Target(
            "has an invalid package target".to_string(),
        )),
        PackageExports::Map(entries) => {
            // Array-index keys have special ECMAScript enumeration order and
            // are not permitted as conditions. Check the whole visited object
            // before selecting any branch, but do not visit unmatched branches.
            if entries
                .iter()
                .any(|(key, _)| canonical_array_index(key).is_some())
            {
                return Err(PackageTargetError::Configuration(
                    "package conditions cannot contain numeric property keys".to_string(),
                ));
            }
            for (condition, value) in entries {
                if !package_condition_matches(condition, conditions) {
                    continue;
                }
                match resolve_package_target_with(
                    package_dir,
                    value,
                    pattern_match,
                    imports,
                    conditions,
                    materialize,
                )? {
                    ExportsTargetResolution::NoMatch => continue,
                    resolved => return Ok(resolved),
                }
            }
            Ok(ExportsTargetResolution::NoMatch)
        }
        PackageExports::Alternatives(alternatives) => {
            if alternatives.is_empty() {
                return Ok(ExportsTargetResolution::Excluded);
            }
            // PACKAGE_TARGET_RESOLVE distinguishes undefined (no active
            // condition) from null (an explicit exclusion). Only undefined
            // lets an enclosing condition object try its next branch. Keep
            // the last null/invalid-target result while skipping unmatched
            // alternatives, including nested arrays.
            let mut last_outcome = Ok(ExportsTargetResolution::NoMatch);
            for alternative in alternatives {
                match resolve_package_target_with(
                    package_dir,
                    alternative,
                    pattern_match,
                    imports,
                    conditions,
                    materialize,
                ) {
                    Ok(ExportsTargetResolution::NoMatch) => {}
                    Ok(ExportsTargetResolution::Excluded) => {
                        last_outcome = Ok(ExportsTargetResolution::Excluded);
                    }
                    Ok(resolved) => return Ok(resolved),
                    Err(error @ PackageTargetError::Target(_)) => last_outcome = Err(error),
                    Err(error) => return Err(error),
                }
            }
            last_outcome
        }
    }
}

/// Convert a relative target's URL path to a file path. Decode once, after
/// separating query/fragment. Refuse encoded separators and traversal before
/// joining; the caller still enforces canonical module-root containment.
#[cfg(test)]
fn package_relative_target(package_dir: &Path, relative: &str) -> Result<PathBuf, String> {
    checked_package_relative_target(package_dir, relative).map_err(|error| error.to_string())
}

fn checked_package_relative_target(
    package_dir: &Path,
    relative: &str,
) -> Result<PathBuf, PackageTargetError> {
    let invalid = || format!("has an invalid or escaping package target `./{relative}`");
    // Invalid URL materialization is not an invalid target alternative. Once
    // selected, encoded separators/invalid encodings cannot fall through to
    // another file. The outward interpreter error still carries its request.
    let decoded = decode_package_url_path(relative).map_err(PackageTargetError::Specifier)?;
    if invalid_package_segments(&decoded) {
        return Err(PackageTargetError::Target(invalid()));
    }
    Ok(package_dir.join(decoded))
}

/// URL metadata retains query/fragment and may name a directory or missing
/// file. Selection still uses the same target/capture validation and ordered
/// alternatives as executable resolution, without requiring a source record.
fn checked_package_relative_url(
    package_dir: &Path,
    relative: &str,
) -> Result<Url, PackageTargetError> {
    let decoded = decode_package_url_path(relative).map_err(PackageTargetError::Specifier)?;
    if decoded.split('/').any(|segment| {
        matches!(segment, "." | "..") || segment.eq_ignore_ascii_case("node_modules")
    }) {
        return Err(PackageTargetError::Target(format!(
            "has an invalid or escaping package target `./{relative}`"
        )));
    }
    Url::from_directory_path(package_dir)
        .map_err(|()| PackageTargetError::Target("package has no absolute URL base".to_string()))?
        .join(&format!("./{relative}"))
        .map_err(|error| PackageTargetError::Specifier(error.to_string()))
}

fn invalid_package_segments(decoded: &str) -> bool {
    decoded.split('/').any(|segment| {
        segment.is_empty()
            || matches!(segment, "." | "..")
            || segment.eq_ignore_ascii_case("node_modules")
    })
}

/// Match reserved segments in the ORIGINAL target/capture, decoding ASCII
/// escapes once and treating encoded separators as segment boundaries. A
/// capture is not itself a file URL: a constant target can legitimately
/// ignore its other bytes. Do not reject UTF-8 or percent syntax here; the
/// existing URL decoder validates any bytes actually used by the target.
/// Only twelve bytes per segment are needed, even for a very long request.
fn has_forbidden_package_segment(path: &str) -> bool {
    fn forbidden(segment: &[u8; 12], length: usize) -> bool {
        match length {
            1 => segment[0] == b'.',
            2 => segment[..2] == *b"..",
            12 => segment.eq_ignore_ascii_case(b"node_modules"),
            _ => false,
        }
    }

    let bytes = path.as_bytes();
    let mut cursor = 0;
    let mut segment = [0_u8; 12];
    let mut length = 0_usize;
    while cursor < bytes.len() {
        let mut byte = bytes[cursor];
        cursor += 1;
        if byte == b'%'
            && let Some(high) = bytes.get(cursor).and_then(|b| (*b as char).to_digit(16))
            && let Some(low) = bytes
                .get(cursor + 1)
                .and_then(|b| (*b as char).to_digit(16))
        {
            byte = ((high << 4) | low) as u8;
            cursor += 2;
        }
        if matches!(byte, b'/' | b'\\') {
            if forbidden(&segment, length) {
                return true;
            }
            length = 0;
        } else {
            if length < segment.len() {
                segment[length] = byte;
            }
            length = length.saturating_add(1);
        }
    }
    forbidden(&segment, length)
}

/// URL decoding shared by export targets and unexported ESM subpaths. The
/// latter are not restricted to an exports map's package-relative segments;
/// final canonical module-root containment is still required by the loader.
fn decode_package_url_path(relative: &str) -> Result<String, String> {
    let pathname = relative.split(['?', '#']).next().unwrap_or(relative);
    decode_package_pathname(pathname)
        .map_err(|_| format!("has an invalid package URL path `{relative}`"))
}

/// Decode the materialized pathname after the URL suffix was separated.
/// Raw pattern captures are checked independently above, before this step.
fn decode_package_pathname(pathname: &str) -> Result<String, String> {
    let invalid = || format!("has an invalid package URL path `{pathname}`");
    let bytes = pathname.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut cursor = 0;
    while cursor < bytes.len() {
        if bytes[cursor] == b'%' {
            let high = bytes
                .get(cursor + 1)
                .and_then(|byte| (*byte as char).to_digit(16));
            let low = bytes
                .get(cursor + 2)
                .and_then(|byte| (*byte as char).to_digit(16));
            let (Some(high), Some(low)) = (high, low) else {
                return Err(invalid());
            };
            let byte = ((high << 4) | low) as u8;
            if matches!(byte, b'/' | b'\\' | 0) {
                return Err(invalid());
            }
            decoded.push(byte);
            cursor += 3;
        } else {
            decoded.push(bytes[cursor]);
            cursor += 1;
        }
    }
    let decoded = String::from_utf8(decoded).map_err(|_| invalid())?;
    if decoded.contains('\\') || decoded.as_bytes().contains(&0) {
        return Err(invalid());
    }
    Ok(decoded)
}

fn resolve_package_imports_target(
    package_dir: &Path,
    specifier: &str,
    imports: &PackageExports,
    conditions: &[&str],
) -> Result<ExportsTargetResolution, ModuleResolutionFailureReason> {
    resolve_package_imports_target_with(
        package_dir,
        specifier,
        imports,
        conditions,
        &checked_package_relative_target,
    )
}

fn resolve_package_imports_target_with<T>(
    package_dir: &Path,
    specifier: &str,
    imports: &PackageExports,
    conditions: &[&str],
    materialize: &impl Fn(&Path, &str) -> Result<T, PackageTargetError>,
) -> Result<ExportsTargetResolution<T>, ModuleResolutionFailureReason> {
    if specifier == "#" || specifier.starts_with("#/") || specifier.ends_with('/') {
        return Err(ModuleResolutionFailureReason::InvalidPackageSpecifier(
            format!("invalid package import specifier `{specifier}`"),
        ));
    }
    let PackageExports::Map(entries) = imports else {
        return Err(ModuleResolutionFailureReason::PackageImportNotDefined);
    };
    let (target, capture) = package_mapping_target(entries, specifier)
        .ok_or(ModuleResolutionFailureReason::PackageImportNotDefined)?;
    match resolve_package_target_with(package_dir, target, capture, true, conditions, materialize)?
    {
        ExportsTargetResolution::Excluded | ExportsTargetResolution::NoMatch => {
            Err(ModuleResolutionFailureReason::PackageImportNotDefined)
        }
        resolved => Ok(resolved),
    }
}

/// Append `.ext` to a path's full file name (`a.min` becomes `a.min.js`),
/// as Node's file probing does, rather than replacing an extension.
pub(super) fn with_appended_extension(path: &Path, extension: &str) -> PathBuf {
    let mut appended = path.as_os_str().to_owned();
    appended.push(".");
    appended.push(extension);
    PathBuf::from(appended)
}

/// Probe legacy package entry points using metadata already read by the
/// caller. In particular, ESM must not reopen an unchecked package manifest.
fn resolve_manifest_main(directory: &Path, manifest: &PackageManifest) -> Option<PathBuf> {
    let main = directory.join(manifest.main()?);
    if main.is_file() {
        return Some(main);
    }
    ["js", "json", "node"]
        .into_iter()
        .map(|extension| with_appended_extension(&main, extension))
        .chain(["index.js", "index.json", "index.node"].map(|index| main.join(index)))
        .find(|candidate| candidate.is_file())
}

/// Shared package-scope walk. A nearest manifest closes the scope even when
/// it has no name or exports, and node_modules is always a boundary.
fn package_scope<E>(
    start: &Path,
    root: &Path,
    read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
) -> Result<Option<(PathBuf, PackageManifest)>, E> {
    for directory in start.ancestors() {
        if !directory.starts_with(root)
            || directory
                .file_name()
                .is_some_and(|name| name == "node_modules")
        {
            break;
        }
        if let Some(manifest) = read_manifest(directory)? {
            return Ok(Some((directory.to_path_buf(), manifest)));
        }
    }
    Ok(None)
}

struct PackageLookup<'a> {
    specifier: &'a str,
    start: &'a Path,
    root: &'a Path,
    conditions: &'a [&'a str],
    mode: PackageLookupMode,
    browser_format: Option<&'a std::cell::Cell<BrowserModuleFormat>>,
}

struct PackageFileSelection<'a> {
    root: &'a Path,
    module_entry: bool,
    browser_format: Option<&'a std::cell::Cell<BrowserModuleFormat>>,
    mapped_by: Option<PackageMapPath<'a>>,
}

/// The path on a CommonJS error identifies the map that selected the
/// missing file. Only construct its string on a lookup miss.
enum PackageMapPath<'a> {
    Directory(&'a Path),
    Manifest(&'a Path),
}

impl<'a> PackageMapPath<'a> {
    fn self_reference(scope: &'a Path, node: NodeBuiltinTarget) -> Self {
        match node {
            NodeBuiltinTarget::Node22 => Self::Manifest(scope),
            NodeBuiltinTarget::Node24 | NodeBuiltinTarget::Node26 => Self::Directory(scope),
        }
    }

    fn missing(self, target: &Path) -> ModuleResolutionFailureReason {
        let path = match self {
            Self::Directory(directory) => directory.display().to_string(),
            Self::Manifest(scope) => scope.join("package.json").display().to_string(),
        };
        ModuleResolutionFailureReason::PackageTargetNotFound {
            target: target.display().to_string(),
            path: Some(path),
        }
    }
}

/// Runtime and offline builds share package selection. Callers supply their
/// own admitted metadata reader, including for legacy file and directory probes.
fn resolve_named_package_from<E>(
    lookup: PackageLookup<'_>,
    read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
    confine_browser_file: &impl Fn(&Path) -> Result<PathBuf, E>,
    failed: &impl Fn(ModuleResolutionFailureReason) -> E,
) -> Result<ModuleResolutionTarget, E> {
    let PackageLookup {
        specifier,
        start,
        root,
        conditions,
        mode,
        browser_format,
    } = lookup;
    if let Some(native) = NativeBuiltinModule::from_specifier(specifier) {
        return Ok(ModuleResolutionTarget::Native(native));
    }
    if specifier.starts_with("node:") || NODE_CORE_MODULE_NAMES.contains(&specifier) {
        return Err(failed(ModuleResolutionFailureReason::Other(format!(
            "`{specifier}` is a Node core module without a runtime module object"
        ))));
    }
    let Some((name, subpath)) = split_package_specifier(specifier) else {
        return Err(failed(ModuleResolutionFailureReason::MalformedSpecifier));
    };
    if let Some((scope, manifest)) = package_scope(start, root, read_manifest)?
        && manifest.name.as_ref().and_then(serde_json::Value::as_str) == Some(name)
        && let Some(exports) = manifest.exports.as_ref()
    {
        let target = resolve_package_exports(&scope, &format!(".{subpath}"), exports, conditions)
            .map_err(failed)?;
        return resolved_package_file(
            target,
            PackageFileSelection {
                root,
                module_entry: false,
                browser_format,
                mapped_by: match mode {
                    PackageLookupMode::CommonJs(node) => {
                        Some(PackageMapPath::self_reference(&scope, node))
                    }
                    PackageLookupMode::CommonJsImport => Some(PackageMapPath::Manifest(start)),
                    _ => None,
                },
            },
            read_manifest,
            confine_browser_file,
            failed,
        );
    }
    for directory in start.ancestors() {
        if !directory.starts_with(root) {
            break;
        }
        if directory
            .file_name()
            .is_some_and(|name| name == "node_modules")
        {
            continue;
        }
        let modules_dir = directory.join("node_modules");
        if !modules_dir.is_dir() {
            continue;
        }
        let package_dir = modules_dir.join(name);
        let legacy_require = matches!(
            mode,
            PackageLookupMode::CommonJs(_) | PackageLookupMode::BrowserCommonJs
        );
        if !legacy_require && !package_dir.is_dir() {
            continue;
        }
        let mut manifest = if package_dir.is_dir() {
            read_manifest(&package_dir)?
        } else {
            None
        };
        if let Some(exports) = manifest
            .as_ref()
            .and_then(|manifest| manifest.exports.as_ref())
        {
            let target =
                resolve_package_exports(&package_dir, &format!(".{subpath}"), exports, conditions)
                    .map_err(failed)?;
            return resolved_package_file(
                target,
                PackageFileSelection {
                    root,
                    module_entry: false,
                    browser_format,
                    mapped_by: match mode {
                        PackageLookupMode::CommonJs(_) => {
                            Some(PackageMapPath::Directory(&package_dir))
                        }
                        PackageLookupMode::CommonJsImport => Some(PackageMapPath::Manifest(start)),
                        _ => None,
                    },
                },
                read_manifest,
                confine_browser_file,
                failed,
            );
        }
        if legacy_require {
            // LOAD_AS_FILE precedes LOAD_AS_DIRECTORY even for bare names.
            // A miss in a nested installation may still resolve at an ancestor.
            let force_directory =
                specifier.ends_with('/') || specifier.ends_with("/.") || specifier.ends_with("/..");
            // The package-root manifest was already admitted and checked for exports.
            // Reuse those exact bytes if LOAD_AS_DIRECTORY needs its main field.
            let found = probe_require_file(
                &modules_dir.join(specifier),
                force_directory,
                &mut |directory| {
                    if directory == package_dir {
                        Ok(manifest.take())
                    } else {
                        read_manifest(directory)
                    }
                },
                failed,
            )?;
            if let Some(path) = found {
                return resolved_package_file(
                    path,
                    PackageFileSelection {
                        root,
                        module_entry: false,
                        browser_format,
                        mapped_by: None,
                    },
                    read_manifest,
                    confine_browser_file,
                    failed,
                );
            }
            continue;
        }
        let module_entry = if mode == PackageLookupMode::BrowserEsm && subpath.is_empty() {
            manifest.as_ref().and_then(PackageManifest::module)
        } else {
            None
        };
        let found = if let Some(module_entry) = module_entry {
            // The bundler convention explicitly chooses an ESM entry,
            // even when its package's Node main is CommonJS. A selected
            // missing entry never falls through to the other format.
            Some(
                checked_package_relative_target(
                    &package_dir,
                    module_entry.strip_prefix("./").unwrap_or(module_entry),
                )
                .map_err(|error| failed(ModuleResolutionFailureReason::Other(error.to_string())))?,
            )
        } else if subpath.is_empty() {
            manifest
                .as_ref()
                .and_then(|manifest| resolve_manifest_main(&package_dir, manifest))
                .or_else(|| {
                    ["index.js", "index.json", "index.node"]
                        .map(|index| package_dir.join(index))
                        .into_iter()
                        .find(|candidate| candidate.is_file())
                })
        } else {
            let decoded = decode_package_url_path(&subpath[1..])
                .map_err(|reason| failed(ModuleResolutionFailureReason::Other(reason)))?;
            Some(package_dir.join(format!("./{decoded}")))
        };
        let target = found.ok_or_else(|| failed(ModuleResolutionFailureReason::ModuleNotFound))?;
        return resolved_package_file(
            target,
            PackageFileSelection {
                root,
                module_entry: module_entry.is_some(),
                browser_format,
                mapped_by: (mode == PackageLookupMode::CommonJsImport)
                    .then_some(PackageMapPath::Manifest(start)),
            },
            read_manifest,
            confine_browser_file,
            failed,
        );
    }
    Err(failed(ModuleResolutionFailureReason::ModuleNotFound))
}

fn resolved_package_file<E>(
    mut target: PathBuf,
    selection: PackageFileSelection<'_>,
    read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
    confine_browser_file: &impl Fn(&Path) -> Result<PathBuf, E>,
    failed: &impl Fn(ModuleResolutionFailureReason) -> E,
) -> Result<ModuleResolutionTarget, E> {
    let PackageFileSelection {
        root,
        module_entry,
        browser_format,
        mapped_by,
    } = selection;
    if !target.is_file() {
        let reason = mapped_by.map_or(ModuleResolutionFailureReason::ModuleNotFound, |map| {
            map.missing(&target)
        });
        return Err(failed(reason));
    }
    if let Some(selected) = browser_format {
        // Format belongs to the canonical target's nearest package scope,
        // which may differ from the manifest that selected this export.
        // Admit the target before consulting any of that scope's metadata.
        target = confine_browser_file(&target)?;
        let extension = target.extension().and_then(|extension| extension.to_str());
        let format = if matches!(extension, Some("cjs" | "cts")) {
            BrowserModuleFormat::CommonJs
        } else if module_entry || matches!(extension, Some("mjs" | "mts")) {
            BrowserModuleFormat::EsModule
        } else if matches!(extension, Some("js" | "jsx" | "ts" | "tsx")) {
            let scope = package_scope(target.parent().unwrap_or(root), root, read_manifest)?;
            scope
                .as_ref()
                .map_or(BrowserModuleFormat::Unspecified, |(_, manifest)| {
                    manifest.browser_format()
                })
        } else {
            BrowserModuleFormat::Unspecified
        };
        selected.set(format);
    }
    Ok(ModuleResolutionTarget::File(target))
}

/// CommonJS file/directory probing with the build's admitted metadata reader.
/// Export-map targets do not call this helper: those paths remain exact.
pub(crate) fn resolve_browser_require_file<E>(
    candidate: &Path,
    force_directory: bool,
    read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
    confine_file: &impl Fn(&Path) -> Result<PathBuf, E>,
    failed: &impl Fn(ModuleResolutionFailureReason) -> E,
) -> Result<PathBuf, E> {
    let path = probe_require_file(candidate, force_directory, read_manifest, failed)?
        .ok_or_else(|| failed(ModuleResolutionFailureReason::ModuleNotFound))?;
    confine_file(&path)
}

fn probe_require_file<E>(
    candidate: &Path,
    force_directory: bool,
    read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
    failed: &impl Fn(ModuleResolutionFailureReason) -> E,
) -> Result<Option<PathBuf>, E> {
    if !force_directory {
        if candidate.is_file() {
            return Ok(Some(candidate.to_path_buf()));
        }
        for extension in ["js", "json", "node"] {
            let path = with_appended_extension(candidate, extension);
            if path.is_file() {
                return Ok(Some(path));
            }
        }
    }
    if candidate.is_dir() {
        // The reader confines package.json before opening it. The selected
        // source is independently confined even when main names ../ paths.
        let manifest = read_manifest(candidate)?;
        if let Some(path) = manifest
            .as_ref()
            .and_then(|manifest| resolve_manifest_main(candidate, manifest))
        {
            return Ok(Some(path));
        }
        for index in ["index.js", "index.json", "index.node"] {
            let path = candidate.join(index);
            if path.is_file() {
                return Ok(Some(path));
            }
        }
        // Node tries the package's own index when a declared main is missing.
        // If neither exists the installation is broken: do not load a different
        // installation from an ancestor's node_modules.
        if manifest.as_ref().and_then(PackageManifest::main).is_some() {
            return Err(failed(ModuleResolutionFailureReason::ModuleNotFound));
        }
    }
    Ok(None)
}

/// Resolve a browser package with canonical exports/imports semantics, using
/// a bounded reader owned by the build's source capture. This cannot grant
/// Node host modules, consult ambient search paths, or execute package code.
pub(crate) fn resolve_browser_package<E>(
    specifier: &str,
    referrer: &Path,
    root: &Path,
    require: bool,
    read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
    confine_file: &impl Fn(&Path) -> Result<PathBuf, E>,
    failed: &impl Fn(ModuleResolutionFailureReason) -> E,
) -> Result<BrowserPackageTarget, E> {
    let start = referrer
        .parent()
        .filter(|directory| directory.starts_with(root))
        .ok_or_else(|| failed(ModuleResolutionFailureReason::MalformedSpecifier))?;
    let conditions = ["browser", if require { "require" } else { "import" }];
    let mode = if require {
        PackageLookupMode::BrowserCommonJs
    } else {
        PackageLookupMode::BrowserEsm
    };
    let format = std::cell::Cell::new(BrowserModuleFormat::Unspecified);
    fn resolve_named<E>(
        lookup: PackageLookup<'_>,
        read_manifest: &mut impl FnMut(&Path) -> Result<Option<PackageManifest>, E>,
        confine_file: &impl Fn(&Path) -> Result<PathBuf, E>,
        failed: &impl Fn(ModuleResolutionFailureReason) -> E,
    ) -> Result<ModuleResolutionTarget, E> {
        resolve_named_package_from(lookup, read_manifest, confine_file, failed)
    }
    let target = if specifier.starts_with('#') {
        let (scope, manifest) = package_scope(start, root, read_manifest)?
            .ok_or_else(|| failed(ModuleResolutionFailureReason::PackageImportNotDefined))?;
        let imports = manifest
            .imports
            .as_ref()
            .ok_or_else(|| failed(ModuleResolutionFailureReason::PackageImportNotDefined))?;
        match resolve_package_imports_target(&scope, specifier, imports, &conditions)
            .map_err(failed)?
        {
            ExportsTargetResolution::Found(path) => resolved_package_file(
                path,
                PackageFileSelection {
                    root,
                    module_entry: false,
                    browser_format: Some(&format),
                    mapped_by: None,
                },
                read_manifest,
                confine_file,
                failed,
            )?,
            ExportsTargetResolution::Package(target) => resolve_named(
                PackageLookup {
                    specifier: &target,
                    start: &scope,
                    root,
                    conditions: &conditions,
                    // Package imports always resolve external targets as
                    // package URLs, including when selected by require.
                    mode: if require {
                        PackageLookupMode::PackageUrl
                    } else {
                        mode
                    },
                    browser_format: Some(&format),
                },
                read_manifest,
                confine_file,
                failed,
            )?,
            ExportsTargetResolution::Excluded | ExportsTargetResolution::NoMatch => {
                return Err(failed(
                    ModuleResolutionFailureReason::PackageImportNotDefined,
                ));
            }
        }
    } else {
        resolve_named(
            PackageLookup {
                specifier,
                start,
                root,
                conditions: &conditions,
                mode,
                browser_format: Some(&format),
            },
            read_manifest,
            confine_file,
            failed,
        )?
    };
    match target {
        ModuleResolutionTarget::File(path) => Ok(BrowserPackageTarget {
            path,
            format: format.get(),
        }),
        ModuleResolutionTarget::Native(_) => Err(failed(ModuleResolutionFailureReason::Other(
            "Node core modules require an explicit external provider in a client build".to_string(),
        ))),
    }
}

impl InterpreterCore {
    /// Package metadata is executable resolution input, not an exemption from
    /// module-root containment. Check it before reading any JSON bytes, and
    /// open the checked canonical path rather than following the original
    /// manifest symlink again. This does not provide descriptor-relative
    /// protection against concurrent replacement of canonical ancestors.
    fn read_contained_package_manifest(
        &self,
        specifier: &str,
        directory: &Path,
    ) -> Result<Option<PackageManifest>, InterpreterError> {
        let path = directory.join("package.json");
        if !path.is_file() {
            return Ok(None);
        }
        let failed = |reason| InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason,
        };
        let canonical = path.canonicalize().map_err(|error| {
            failed(ModuleResolutionFailureReason::Other(format!(
                "failed to canonicalize {}: {error}",
                path.display()
            )))
        })?;
        self.canonicalize_module_candidate(specifier, &canonical)?;
        read_package_manifest_file(&canonical, |bytes| {
            self.observe_module_input(&canonical, bytes)
        })
        .map(Some)
        .map_err(failed)
    }

    /// The nearest package scope determines a module's declared format.
    /// Reuse the same bounded, containment-checked metadata reader as package
    /// resolution, including its node_modules and configured-root boundaries.
    pub(super) fn package_parse_goal_for_module(
        &self,
        resolved: &str,
    ) -> Result<Option<ParseGoal>, InterpreterError> {
        let Some(root) = self.canonical_module_root_path() else {
            return Ok(None);
        };
        let Some(directory) = Path::new(resolved).parent() else {
            return Ok(None);
        };
        let Some((_, manifest)) = self.require_package_scope(resolved, directory, &root)? else {
            return Ok(None);
        };
        Ok(
            match manifest
                .module_type
                .as_ref()
                .and_then(serde_json::Value::as_str)
            {
                Some("module") => Some(ParseGoal::Module),
                Some("commonjs") => Some(ParseGoal::Script),
                _ => None,
            },
        )
    }

    /// Before the loader asks for `path`. In the folder that the program's
    /// `fs` reads, whether a file is there is `Internal`, and what it holds has
    /// the label `fs` gives it. Neither a thrown error nor the loaded code
    /// carries that label, so the run does (bd-3h36g).
    pub(super) fn raise_for_host_file(&mut self, path: &Path) -> Result<(), InterpreterError> {
        let Some(root) = self.config.host_file_root.as_deref() else {
            return Ok(());
        };
        let is_below = |at: &Path| at.canonicalize().is_ok_and(|real| real.starts_with(root));
        if !path.starts_with(root) && !path.ancestors().any(is_below) {
            return Ok(());
        }
        let class = self.config.file_read_class.map(|class| class.label());
        let label = match class {
            Some(class) if path.symlink_metadata().is_ok() => class.join(&Label::Internal),
            _ => Label::Internal,
        };
        self.raise_run_label(&label)
    }

    /// What the module file `resolved` is to the program that loads it
    /// (bd-ofic9). The modules of a program are as public as the program itself,
    /// if they hold code and the program cannot have written them: otherwise it
    /// could pass protected data through a file. A module below the folder of
    /// `fs` has marked the run already, see [`Self::raise_for_host_file`].
    pub(super) fn module_file_origin(&self, resolved: &str) -> LoadedFrom {
        let granted = &self.config.granted_capabilities;
        let may_have_written = granted.contains(&RuntimeCapability::ProcessSpawn)
            || (granted.contains(&RuntimeCapability::FsWrite)
                && self.config.host_file_root.is_none());
        if may_have_written || !self.is_module_code(resolved) {
            LoadedFrom::Host
        } else {
            LoadedFrom::Program
        }
    }

    /// Whether a module file is code. Beside the program, `credentials.json` or
    /// `.env` is data that `require` can read. Everything in an installed
    /// package is code: packages keep tables in JSON files.
    pub(super) fn is_module_code(&self, resolved: &str) -> bool {
        let path = Path::new(resolved);
        path.extension()
            .and_then(std::ffi::OsStr::to_str)
            .is_some_and(|extension| {
                matches!(
                    extension,
                    "js" | "mjs" | "cjs" | "jsx" | "ts" | "mts" | "cts" | "tsx" | "wasm"
                )
            })
            || self.canonical_module_root_path().is_some_and(|root| {
                path.strip_prefix(root).is_ok_and(|below| {
                    below
                        .components()
                        .any(|part| part.as_os_str() == "node_modules")
                })
            })
    }

    /// [`Self::raise_for_host_file`] for every place where a package can be that
    /// the current module names. The package that the module belongs to can map
    /// a name into that folder.
    pub(super) fn raise_for_host_package(
        &mut self,
        specifier: &str,
        defaults: &[&str],
    ) -> Result<(), InterpreterError> {
        if self.config.host_file_root.is_none() {
            return Ok(());
        }
        let Some(root) = self.canonical_module_root_path() else {
            return Ok(());
        };
        let start = self
            .current_module_specifier
            .as_deref()
            .and_then(|label| Path::new(label).parent())
            .and_then(|directory| directory.canonicalize().ok())
            .filter(|directory| directory.starts_with(&root))
            .unwrap_or_else(|| root.clone());
        let installed = |from: &Path, name: &str| -> Vec<PathBuf> {
            Self::commonjs_node_module_directories(from, &root)
                .into_iter()
                .map(|directory| directory.join(name))
                .collect()
        };
        let mut places = installed(&start, specifier);
        // The lookup itself reports a manifest or a mapping that is wrong.
        if let Ok(Some((scope, manifest))) = self.require_package_scope(specifier, &start, &root) {
            let conditions = self.effective_module_conditions(specifier, defaults)?;
            if let Some(imports) = &manifest.imports
                && specifier.starts_with('#')
            {
                match resolve_package_imports_target(&scope, specifier, imports, &conditions) {
                    Ok(ExportsTargetResolution::Found(path)) => places.push(path),
                    Ok(ExportsTargetResolution::Package(name)) => {
                        places.extend(installed(&scope, &name));
                    }
                    _ => {}
                }
            } else if let Some(exports) = &manifest.exports
                && let Some((name, subpath)) = split_package_specifier(specifier)
                && manifest.name.as_ref().and_then(serde_json::Value::as_str) == Some(name)
                && let Ok(path) =
                    resolve_package_exports(&scope, &format!(".{subpath}"), exports, &conditions)
            {
                places.push(path);
            }
        }
        for place in places {
            self.raise_for_host_file(&place)?;
        }
        Ok(())
    }

    /// The module root, canonicalized: the boundary every resolved module and
    /// every `node_modules` lookup must stay inside.
    pub(super) fn canonical_module_root_path(&self) -> Option<PathBuf> {
        self.config.canonical_module_root.clone().or_else(|| {
            self.config
                .module_root
                .as_deref()
                .and_then(|root| Path::new(root).canonicalize().ok())
        })
    }

    /// Normalize a caller-selected search directory without granting it a
    /// new filesystem root. Check the nearest existing ancestor as well as the
    /// lexical path, including when the directory itself does not exist.
    fn contained_require_search_base(
        &self,
        specifier: &str,
        root: &Path,
        path: &Path,
    ) -> Result<PathBuf, InterpreterError> {
        let refuse = || InterpreterError::ModuleLoweringFailed {
            specifier: specifier.to_string(),
            error: "CommonJS search path escapes or cannot authenticate the module root"
                .to_string(),
        };
        let joined = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        let mut normalized = PathBuf::new();
        for component in joined.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    normalized.pop();
                }
                component => normalized.push(component.as_os_str()),
            }
        }
        if !normalized.starts_with(root) {
            return Err(refuse());
        }
        let mut ancestor = normalized.as_path();
        loop {
            match std::fs::symlink_metadata(ancestor) {
                Ok(_) => {
                    let canonical = ancestor.canonicalize().map_err(|_| refuse())?;
                    if !canonical.starts_with(root) {
                        return Err(refuse());
                    }
                    break;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    ancestor = ancestor.parent().ok_or_else(refuse)?;
                }
                Err(_) => return Err(refuse()),
            }
        }
        Ok(normalized)
    }

    fn commonjs_lookup_start(
        &self,
        specifier: &str,
    ) -> Result<(PathBuf, PathBuf), InterpreterError> {
        let root = self.canonical_module_root_path().ok_or_else(|| {
            InterpreterError::ModuleLoweringFailed {
                specifier: specifier.to_string(),
                error: "CommonJS search paths require an authenticated module root".to_string(),
            }
        })?;
        let directory = self
            .current_module_specifier
            .as_deref()
            .and_then(|caller| Path::new(caller).parent())
            .unwrap_or(&root);
        let start = self.contained_require_search_base(specifier, &root, directory)?;
        Ok((root, start))
    }

    fn commonjs_node_module_directories(start: &Path, root: &Path) -> Vec<PathBuf> {
        start
            .ancestors()
            .take_while(|directory| directory.starts_with(root))
            .filter(|directory| {
                directory
                    .file_name()
                    .is_none_or(|name| name != "node_modules")
            })
            .map(|directory| directory.join("node_modules"))
            .collect()
    }

    pub(super) fn require_lookup_directories(
        &self,
        specifier: &str,
    ) -> Result<Vec<String>, InterpreterError> {
        let (root, start) = self.commonjs_lookup_start(specifier)?;
        let directories = if crate::module_resolver::is_commonjs_relative_specifier(specifier) {
            vec![start]
        } else {
            Self::commonjs_node_module_directories(&start, &root)
        };
        // Ambient NODE_PATH, home directories and installation-wide modules
        // have not been admitted to this execution's authority.
        Ok(directories
            .into_iter()
            .map(|directory| directory.display().to_string())
            .collect())
    }

    pub(super) fn resolve_require_specifier_from_paths(
        &mut self,
        specifier: &str,
        paths: &[String],
    ) -> Result<String, InterpreterError> {
        let failed = |reason| InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason,
        };
        let (root, caller) = self.commonjs_lookup_start(specifier)?;
        let relative = crate::module_resolver::is_commonjs_relative_specifier(specifier);
        let mut directories = Vec::new();
        let mut seen = BTreeSet::new();
        for path in paths {
            self.raise_for_host_file(&root.join(path))?;
            let start = self.contained_require_search_base(specifier, &root, Path::new(path))?;
            let expanded = if relative {
                vec![start]
            } else {
                Self::commonjs_node_module_directories(&start, &root)
            };
            for directory in expanded {
                if seen.insert(directory.clone()) {
                    directories.push(directory);
                }
            }
        }
        // Private imports and self references belong to the original caller.
        // Absolute requests retain the loader's existing absolute-path policy.
        if specifier.starts_with('#') || Path::new(specifier).is_absolute() {
            return self.resolve_require_specifier(specifier);
        }
        for directory in &directories {
            self.raise_for_host_file(&directory.join(specifier))?;
        }
        let conditions: Vec<String> = self
            .effective_module_conditions(specifier, REQUIRE_EXPORT_CONDITIONS)?
            .iter()
            .map(|condition| (*condition).to_string())
            .collect();
        let conditions: Vec<&str> = conditions.iter().map(String::as_str).collect();
        let package = if relative {
            None
        } else {
            Some(
                split_package_specifier(specifier)
                    .ok_or_else(|| failed(ModuleResolutionFailureReason::MalformedSpecifier))?,
            )
        };
        if let Some((name, subpath)) = package
            && let Some((scope, manifest)) =
                self.require_package_scope(specifier, &caller, &root)?
            && manifest.name.as_ref().and_then(serde_json::Value::as_str) == Some(name)
            && let Some(exports) = manifest.exports.as_ref()
        {
            let target =
                resolve_package_exports(&scope, &format!(".{subpath}"), exports, &conditions)
                    .map_err(failed)?;
            self.raise_for_host_file(&target)?;
            if !target.is_file() {
                let map = PackageMapPath::self_reference(&scope, self.config.node_builtins);
                return Err(failed(map.missing(&target)));
            }
            self.contained_require_search_base(specifier, &root, &target)?;
            let canonical = self.canonicalize_module_candidate(specifier, &target)?;
            return Ok(self.module_key_for_canonical_path(&canonical));
        }
        for directory in directories {
            self.contained_require_search_base(specifier, &root, &directory)?;
            if let Some((name, subpath)) = package {
                let package_directory = directory.join(name);
                let manifest =
                    self.read_contained_package_manifest(specifier, &package_directory)?;
                if let Some(exports) = manifest
                    .as_ref()
                    .and_then(|manifest| manifest.exports.as_ref())
                {
                    let target = resolve_package_exports(
                        &package_directory,
                        &format!(".{subpath}"),
                        exports,
                        &conditions,
                    )
                    .map_err(failed)?;
                    // A selected exports entry owns the answer even if missing;
                    // another installation cannot replace the selected package.
                    if !target.is_file() {
                        return Err(failed(
                            PackageMapPath::Directory(&package_directory).missing(&target),
                        ));
                    }
                    self.contained_require_search_base(specifier, &root, &target)?;
                    let canonical = self.canonicalize_module_candidate(specifier, &target)?;
                    return Ok(self.module_key_for_canonical_path(&canonical));
                }
            }
            let candidate =
                self.contained_require_search_base(specifier, &root, &directory.join(specifier))?;
            let force_directory = matches!(specifier, "." | "..") || specifier.ends_with('/');
            if let Some(target) = self.resolve_require_candidate(&candidate, force_directory)? {
                self.contained_require_search_base(specifier, &root, &target)?;
                let canonical = self.canonicalize_module_candidate(specifier, &target)?;
                return Ok(self.module_key_for_canonical_path(&canonical));
            }
        }
        Err(failed(ModuleResolutionFailureReason::ModuleNotFound))
    }

    /// Resolve a bare `require` specifier the way Node does for CommonJS:
    /// core modules first, then each `node_modules` directory from the
    /// requiring module's directory up to the module root, reading the
    /// package's `exports` when it declares one and otherwise its files,
    /// `main`, and `index`.
    pub(super) fn resolve_bare_require_specifier(
        &self,
        specifier: &str,
    ) -> Result<PathBuf, InterpreterError> {
        let conditions = self.effective_module_conditions(specifier, REQUIRE_EXPORT_CONDITIONS)?;
        match self.resolve_bare_package_specifier(
            specifier,
            &conditions,
            PackageLookupMode::CommonJs(self.config.node_builtins),
        )? {
            ModuleResolutionTarget::File(path) => Ok(path),
            ModuleResolutionTarget::Native(_) => Err(InterpreterError::ModuleResolutionFailed {
                specifier: specifier.to_string(),
                reason: ModuleResolutionFailureReason::Other(
                    "ERR_INVALID_URL_SCHEME: a CommonJS package import cannot target a Node core module; it must resolve to a file"
                        .to_string(),
                ),
            }),
        }
    }

    /// An ES module's bare specifier (bd-mgfhs): match `import` conditions,
    /// select the nearest package, and resolve unexported subpaths exactly.
    pub(super) fn resolve_bare_import_specifier(
        &self,
        specifier: &str,
    ) -> Result<ModuleResolutionTarget, InterpreterError> {
        let conditions = self.effective_module_conditions(specifier, IMPORT_EXPORT_CONDITIONS)?;
        self.resolve_bare_package_specifier(specifier, &conditions, PackageLookupMode::PackageUrl)
    }

    /// Node's synchronous import.meta.resolve: URL selection and bounded
    /// filesystem metadata only. Missing files and directories retain their
    /// lexical URL; only a selected ordinary file receives realpath identity.
    pub(super) fn resolve_import_meta_url(
        &mut self,
        specifier: &str,
    ) -> Result<String, InterpreterError> {
        let failed = |reason| InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason,
        };
        self.check_temporary_memory_budget(Self::url_parse_working_upper_bound(
            u64::try_from(specifier.len()).unwrap_or(u64::MAX),
            self.current_module_specifier
                .as_ref()
                .map_or(0, |origin| origin.len() as u64),
        ))?;
        let absolute = match Url::parse(specifier) {
            Ok(url) => Some(url),
            Err(url::ParseError::RelativeUrlWithoutBase) => None,
            Err(_) => return Err(self.throw_invalid_url_error(specifier)),
        };
        let selected = if let Some(canonical) = node_builtin_specifier(specifier) {
            Url::parse(canonical)
                .map_err(|_| failed(ModuleResolutionFailureReason::MalformedSpecifier))?
        } else if let Some(url) = absolute {
            url
        } else if specifier.starts_with("./")
            || specifier.starts_with("../")
            || specifier.starts_with('/')
        {
            let root = self.canonical_module_root_path().ok_or_else(|| {
                failed(ModuleResolutionFailureReason::Other(
                    "URL metadata requires a module root".to_string(),
                ))
            })?;
            let origin = self.current_module_specifier.as_deref().ok_or_else(|| {
                failed(ModuleResolutionFailureReason::Other(
                    "URL metadata has no defining module".to_string(),
                ))
            })?;
            let origin = if Path::new(origin).is_absolute() {
                PathBuf::from(origin)
            } else {
                root.join(origin)
            };
            let base = Url::from_file_path(origin)
                .map_err(|()| failed(ModuleResolutionFailureReason::MalformedSpecifier))?;
            base.join(specifier)
                .map_err(|_| self.throw_invalid_url_error(specifier))?
        } else {
            let root = self
                .canonical_module_root_path()
                .ok_or_else(|| failed(ModuleResolutionFailureReason::BareSpecifiersNotSupported))?;
            let start = self
                .current_module_specifier
                .as_deref()
                .and_then(|label| Path::new(label).parent())
                .and_then(|directory| directory.canonicalize().ok())
                .filter(|directory| directory.starts_with(&root))
                .unwrap_or_else(|| root.clone());
            self.raise_for_host_package(specifier, IMPORT_EXPORT_CONDITIONS)?;
            let conditions =
                self.effective_module_conditions(specifier, IMPORT_EXPORT_CONDITIONS)?;
            self.resolve_import_meta_package(specifier, &start, &root, &conditions)?
        };
        if selected.scheme() != "file" {
            return Ok(selected.to_string());
        }
        let encoded = selected.path().to_ascii_lowercase();
        if encoded.contains("%2f") || encoded.contains("%5c") || encoded.contains("%00") {
            return Err(self.throw_legacy_url_type_error(
                "ERR_INVALID_MODULE_SPECIFIER",
                format!("Invalid module specifier '{specifier}': encoded separator or NUL"),
            ));
        }
        let path = selected
            .to_file_path()
            .map_err(|()| self.throw_invalid_url_error(specifier))?;
        let root = self.canonical_module_root_path().ok_or_else(|| {
            failed(ModuleResolutionFailureReason::Other(
                "URL metadata requires a module root".to_string(),
            ))
        })?;
        if !path.starts_with(&root) {
            return Err(failed(ModuleResolutionFailureReason::Other(
                "module URL escapes module root".to_string(),
            )));
        }
        self.raise_for_host_file(&path)?;
        // Missing descendants still inherit their nearest existing parent's
        // containment boundary. This check never opens target file contents.
        if let Some(existing) = path.ancestors().find(|ancestor| ancestor.exists()) {
            let canonical = existing
                .canonicalize()
                .map_err(|error| failed(ModuleResolutionFailureReason::Other(error.to_string())))?;
            if !canonical.starts_with(&root) {
                return Err(failed(ModuleResolutionFailureReason::Other(
                    "module URL escapes module root".to_string(),
                )));
            }
        }
        if selected.path().ends_with('/') || !path.is_file() {
            return Ok(selected.to_string());
        }
        let canonical = self.canonicalize_module_candidate(specifier, &path)?;
        let mut resolved = Url::from_file_path(canonical)
            .map_err(|()| failed(ModuleResolutionFailureReason::MalformedSpecifier))?;
        resolved.set_query(selected.query());
        resolved.set_fragment(selected.fragment());
        Ok(resolved.to_string())
    }

    fn resolve_import_meta_package(
        &self,
        specifier: &str,
        start: &Path,
        root: &Path,
        conditions: &[&str],
    ) -> Result<Url, InterpreterError> {
        let failed = |reason| InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason,
        };
        if let Some(canonical) = node_builtin_specifier(specifier) {
            return Url::parse(canonical)
                .map_err(|_| failed(ModuleResolutionFailureReason::MalformedSpecifier));
        }
        let scope = self.require_package_scope(specifier, start, root)?;
        if specifier.starts_with('#') {
            let (directory, manifest) = scope
                .ok_or_else(|| failed(ModuleResolutionFailureReason::PackageImportNotDefined))?;
            let imports = manifest
                .imports
                .as_ref()
                .ok_or_else(|| failed(ModuleResolutionFailureReason::PackageImportNotDefined))?;
            let selected = resolve_package_imports_target_with(
                &directory,
                specifier,
                imports,
                conditions,
                &checked_package_relative_url,
            )
            .map_err(failed)?;
            return match selected {
                ExportsTargetResolution::Found(url) => Ok(url),
                ExportsTargetResolution::Package(target) => {
                    self.resolve_import_meta_named_package(&target, &directory, root, conditions)
                }
                ExportsTargetResolution::Excluded | ExportsTargetResolution::NoMatch => Err(
                    failed(ModuleResolutionFailureReason::PackageImportNotDefined),
                ),
            };
        }
        self.resolve_import_meta_named_package(specifier, start, root, conditions)
    }

    fn resolve_import_meta_named_package(
        &self,
        specifier: &str,
        start: &Path,
        root: &Path,
        conditions: &[&str],
    ) -> Result<Url, InterpreterError> {
        let failed = |reason| InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason,
        };
        if let Some(canonical) = node_builtin_specifier(specifier) {
            return Url::parse(canonical)
                .map_err(|_| failed(ModuleResolutionFailureReason::MalformedSpecifier));
        }
        let (name, subpath) = split_package_specifier(specifier)
            .ok_or_else(|| failed(ModuleResolutionFailureReason::MalformedSpecifier))?;
        let exported = |directory: &Path, exports: &PackageExports| {
            resolve_package_exports_with(
                directory,
                &format!(".{subpath}"),
                exports,
                conditions,
                &checked_package_relative_url,
            )
            .map_err(failed)
        };
        if let Some((directory, manifest)) = self.require_package_scope(specifier, start, root)?
            && manifest.name.as_ref().and_then(serde_json::Value::as_str) == Some(name)
            && let Some(exports) = manifest.exports.as_ref()
        {
            return exported(&directory, exports);
        }
        for directory in start.ancestors() {
            if !directory.starts_with(root) {
                break;
            }
            if directory
                .file_name()
                .is_some_and(|name| name == "node_modules")
            {
                continue;
            }
            let package = directory.join("node_modules").join(name);
            if !package.is_dir() {
                continue;
            }
            let manifest = self.read_contained_package_manifest(specifier, &package)?;
            if let Some(exports) = manifest
                .as_ref()
                .and_then(|manifest| manifest.exports.as_ref())
            {
                return exported(&package, exports);
            }
            if !subpath.is_empty() {
                return checked_package_relative_url(&package, &subpath[1..]).map_err(|reason| {
                    failed(ModuleResolutionFailureReason::Other(reason.to_string()))
                });
            }
            let path = manifest
                .as_ref()
                .and_then(|manifest| resolve_manifest_main(&package, manifest))
                .or_else(|| {
                    ["index.js", "index.json", "index.node"]
                        .into_iter()
                        .map(|name| package.join(name))
                        .find(|path| path.is_file())
                })
                .ok_or_else(|| failed(ModuleResolutionFailureReason::ModuleNotFound))?;
            return Url::from_file_path(path)
                .map_err(|()| failed(ModuleResolutionFailureReason::MalformedSpecifier));
        }
        Err(failed(ModuleResolutionFailureReason::ModuleNotFound))
    }

    fn effective_module_conditions<'a>(
        &'a self,
        specifier: &str,
        defaults: &'a [&'a str],
    ) -> Result<std::borrow::Cow<'a, [&'a str]>, InterpreterError> {
        // The ordinary no-custom-condition path borrows the static defaults:
        // no allocation, sorting or string copies on a package lookup.
        if self.config.module_conditions.is_empty() {
            return Ok(std::borrow::Cow::Borrowed(defaults));
        }
        // Direct interpreter embedders receive the same bounded contract as
        // orchestrator callers. Validate before consulting any package file.
        InterpreterConfig::validate_module_conditions(&self.config.module_conditions).map_err(
            |detail| InterpreterError::ModuleResolutionFailed {
                specifier: specifier.to_string(),
                reason: ModuleResolutionFailureReason::Other(detail.to_string()),
            },
        )?;
        let mut conditions: Vec<_> = defaults
            .iter()
            .copied()
            .chain(self.config.module_conditions.iter().map(String::as_str))
            .collect();
        conditions.sort_unstable();
        conditions.dedup();
        Ok(std::borrow::Cow::Owned(conditions))
    }

    fn resolve_bare_package_specifier(
        &self,
        specifier: &str,
        conditions: &[&str],
        mode: PackageLookupMode,
    ) -> Result<ModuleResolutionTarget, InterpreterError> {
        let failed = |reason| InterpreterError::ModuleResolutionFailed {
            specifier: specifier.to_string(),
            reason,
        };
        if names_no_core_module(specifier) {
            return Err(failed(ModuleResolutionFailureReason::ModuleNotFound));
        }
        let core_name = specifier.strip_prefix("node:");
        if core_name.is_some() || NODE_CORE_MODULE_NAMES.contains(&specifier) {
            return Err(failed(ModuleResolutionFailureReason::Other(format!(
                "`{}` is a Node core module; its recognized call forms are lowered, but it has no runtime module object",
                core_name.unwrap_or(specifier)
            ))));
        }
        let Some(root) = self.canonical_module_root_path() else {
            return Err(failed(
                ModuleResolutionFailureReason::BareSpecifiersNotSupported,
            ));
        };
        let start = self
            .current_module_specifier
            .as_deref()
            .and_then(|label| Path::new(label).parent())
            .and_then(|dir| dir.canonicalize().ok())
            .filter(|dir| dir.starts_with(&root))
            .unwrap_or_else(|| root.clone());
        if specifier.starts_with('#')
            && let Some((scope, manifest)) = self.require_package_scope(specifier, &start, &root)?
            && let Some(imports) = manifest.imports.as_ref()
        {
            let target = resolve_package_imports_target(&scope, specifier, imports, conditions)
                .map_err(failed)?;
            let commonjs = matches!(mode, PackageLookupMode::CommonJs(_));
            return match target {
                ExportsTargetResolution::Found(path) if path.is_file() => {
                    Ok(ModuleResolutionTarget::File(path))
                }
                ExportsTargetResolution::Found(path) if commonjs => {
                    Err(failed(PackageMapPath::Manifest(&scope).missing(&path)))
                }
                ExportsTargetResolution::Package(target) => self
                    .resolve_named_require_from(
                        &target,
                        &scope,
                        &root,
                        conditions,
                        if commonjs {
                            PackageLookupMode::CommonJsImport
                        } else {
                            PackageLookupMode::PackageUrl
                        },
                    )
                    .map_err(|error| match error {
                        InterpreterError::ModuleResolutionFailed {
                            reason: ModuleResolutionFailureReason::ModuleNotFound,
                            ..
                        } if commonjs => {
                            failed(ModuleResolutionFailureReason::PackageTargetNotFound {
                                target: specifier.to_string(),
                                path: None,
                            })
                        }
                        InterpreterError::ModuleResolutionFailed { reason, .. } => failed(reason),
                        other => other,
                    }),
                _ => Err(failed(ModuleResolutionFailureReason::ModuleNotFound)),
            };
        }
        // ESM private imports never fall through to node_modules/#name.
        // CommonJS retains that historical fallback without an imports map.
        if mode == PackageLookupMode::PackageUrl && specifier.starts_with('#') {
            return Err(failed(
                ModuleResolutionFailureReason::PackageImportNotDefined,
            ));
        }
        self.resolve_named_require_from(specifier, &start, &root, conditions, mode)
    }

    /// External imports targets resolve from their owning package, not from a
    /// potentially deeper requiring file. This is also the ordinary bare-name
    /// path; aliases do not fork package lookup or mutate the executing module.
    fn resolve_named_require_from(
        &self,
        specifier: &str,
        start: &Path,
        root: &Path,
        conditions: &[&str],
        mode: PackageLookupMode,
    ) -> Result<ModuleResolutionTarget, InterpreterError> {
        resolve_named_package_from(
            PackageLookup {
                specifier,
                start,
                root,
                conditions,
                mode,
                browser_format: None,
            },
            &mut |directory| self.read_contained_package_manifest(specifier, directory),
            &|path| Ok(path.to_path_buf()),
            &|reason| InterpreterError::ModuleResolutionFailed {
                specifier: specifier.to_string(),
                reason,
            },
        )
    }

    /// The nearest package.json owns both self references and private imports.
    /// A dependency without a manifest cannot inherit its consumer's scope
    /// across node_modules. The configured module root is also a hard stop.
    fn require_package_scope(
        &self,
        specifier: &str,
        start: &Path,
        root: &Path,
    ) -> Result<Option<(PathBuf, PackageManifest)>, InterpreterError> {
        package_scope(start, root, &mut |directory| {
            self.read_contained_package_manifest(specifier, directory)
        })
    }

    /// CommonJS LOAD_AS_FILE and LOAD_AS_DIRECTORY, with runtime metadata admission.
    pub(super) fn resolve_require_candidate(
        &self,
        candidate: &Path,
        force_directory: bool,
    ) -> Result<Option<PathBuf>, InterpreterError> {
        let specifier = candidate.display().to_string();
        probe_require_file(
            candidate,
            force_directory,
            &mut |directory| self.read_contained_package_manifest(&specifier, directory),
            &|reason| InterpreterError::ModuleResolutionFailed {
                specifier: specifier.clone(),
                reason,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn package_test_core(root: &Path) -> InterpreterCore {
        let mut config = InterpreterConfig::quickjs_defaults();
        config.module_root = Some(root.display().to_string());
        config.canonical_module_root = Some(root.canonicalize().expect("canonical test root"));
        InterpreterCore::new(config, "package-resolution-test")
    }

    fn write_package_fixture(root: &Path, relative: &str, content: &str) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().expect("fixture parent")).expect("fixture directory");
        fs::write(path, content).expect("fixture file");
    }

    fn assert_package_path(
        actual: Result<impl Into<ModuleResolutionTarget>, InterpreterError>,
        expected: &Path,
    ) {
        let ModuleResolutionTarget::File(actual) = actual.expect("resolved package").into() else {
            panic!("expected a source file, got a native provider");
        };
        assert_eq!(
            actual.canonicalize().expect("resolved path"),
            expected.canonicalize().expect("expected path")
        );
    }

    #[test]
    fn client_module_preference_does_not_change_runtime_package_selection() {
        let root = tempfile::tempdir().unwrap();
        write_package_fixture(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"type":"commonjs","main":"./main.cjs","module":"./browser.mjs"}"#,
        );
        write_package_fixture(
            root.path(),
            "node_modules/dual/main.cjs",
            "module.exports = 1;",
        );
        write_package_fixture(
            root.path(),
            "node_modules/dual/browser.mjs",
            "export const value = 2;",
        );
        write_package_fixture(root.path(), "entry.mjs", "import 'dual';");
        let core = package_test_core(root.path());
        assert_package_path(
            core.resolve_bare_import_specifier("dual"),
            &root.path().join("node_modules/dual/main.cjs"),
        );
        assert_package_path(
            core.resolve_bare_require_specifier("dual"),
            &root.path().join("node_modules/dual/main.cjs"),
        );
        let browser = resolve_browser_package(
            "dual",
            &root.path().join("entry.mjs"),
            root.path(),
            false,
            &mut read_package_manifest,
            &|path| path.canonicalize().map_err(|error| error.to_string()),
            &|reason| reason.to_string(),
        )
        .unwrap();
        assert_eq!(
            browser.path.canonicalize().unwrap(),
            root.path()
                .join("node_modules/dual/browser.mjs")
                .canonicalize()
                .unwrap(),
        );
    }

    #[test]
    fn browser_packages_keep_private_import_scope_and_core_module_precedence() {
        let root = tempfile::tempdir().unwrap();
        write_package_fixture(
            root.path(),
            "package.json",
            r##"{"imports":{"#private":"./secret.mjs"}}"##,
        );
        write_package_fixture(root.path(), "secret.mjs", "export const value = 1;");
        write_package_fixture(root.path(), "nested/package.json", "{}");
        write_package_fixture(root.path(), "nested/entry.mjs", "");
        write_package_fixture(
            root.path(),
            "node_modules/fs/index.js",
            "export const value = 2;",
        );
        for request in ["#private", "fs"] {
            assert!(
                resolve_browser_package(
                    request,
                    &root.path().join("nested/entry.mjs"),
                    root.path(),
                    false,
                    &mut read_package_manifest,
                    &|path| path.canonicalize().map_err(|error| error.to_string()),
                    &|reason| reason.to_string(),
                )
                .is_err(),
                "{request}: package scope or a core name must not fall through",
            );
        }
    }

    #[test]
    fn private_imports_keep_native_provider_identity_and_condition_selection() {
        let root = tempfile::tempdir().unwrap();
        write_package_fixture(
            root.path(),
            "package.json",
            r##"{"imports":{"#path":"path","#parts/*":"path/*","#dual":{"import":"path/posix","require":"./fallback.cjs"},"#invalid":"node:path","#opaque":"inspector"}}"##,
        );
        write_package_fixture(root.path(), "fallback.cjs", "module.exports = 42;");
        // A user package with the core module's name must not be selected.
        write_package_fixture(
            root.path(),
            "node_modules/path/package.json",
            r#"{"main":"index.js"}"#,
        );
        write_package_fixture(
            root.path(),
            "node_modules/path/index.js",
            "throw 'core module was shadowed';",
        );
        write_package_fixture(
            root.path(),
            "node_modules/inspector/index.js",
            "throw 'unsupported core module was shadowed';",
        );
        let core = package_test_core(root.path());
        for (request, expected) in [
            ("#path", NativeBuiltinModule::Path),
            ("#parts/posix", NativeBuiltinModule::PathPosix),
            ("#parts/win32", NativeBuiltinModule::PathWin32),
            ("#dual", NativeBuiltinModule::PathPosix),
        ] {
            assert_eq!(
                core.resolve_bare_import_specifier(request).unwrap(),
                ModuleResolutionTarget::Native(expected),
                "{request}"
            );
        }
        assert_package_path(
            core.resolve_bare_require_specifier("#dual"),
            &root.path().join("fallback.cjs"),
        );
        // Node's CommonJS loader requires package-import targets to be file
        // URLs. Adding ESM support must not widen this separate boundary.
        let error = core.resolve_bare_require_specifier("#path").unwrap_err();
        assert!(error.to_string().contains("ERR_INVALID_URL_SCHEME"));
        assert!(error.to_string().contains("Node core module"));
        let invalid = core.resolve_bare_import_specifier("#invalid").unwrap_err();
        assert!(invalid.to_string().contains("ERR_INVALID_PACKAGE_TARGET"));
        let opaque = core.resolve_bare_import_specifier("#opaque").unwrap_err();
        assert!(opaque.to_string().contains("core module"));
    }

    #[test]
    fn conditional_arrays_preserve_unmatched_excluded_and_invalid_states() {
        let directory = Path::new("/conditional-array-package");
        for conditions in [REQUIRE_EXPORT_CONDITIONS, IMPORT_EXPORT_CONDITIONS] {
            for target in [
                r#"[{"browser":"./browser.cjs"}]"#,
                r#"[[{"browser":"./browser.cjs"}],{}]"#,
                r#"[{"browser":null},{"development":[]}]"#,
            ] {
                let target: PackageExports = serde_json::from_str(target).unwrap();
                assert!(matches!(
                    resolve_package_target(directory, &target, None, false, conditions),
                    Ok(ExportsTargetResolution::NoMatch)
                ));
            }
            for target in [
                "[]",
                "[null]",
                r#"[null,{"browser":"./browser.cjs"}]"#,
                r#"[[],{}]"#,
                r#"["../invalid.cjs",null,{"browser":"./browser.cjs"}]"#,
                r#"[["../invalid.cjs"],null,{}]"#,
            ] {
                let target: PackageExports = serde_json::from_str(target).unwrap();
                assert!(matches!(
                    resolve_package_target(directory, &target, None, false, conditions),
                    Ok(ExportsTargetResolution::Excluded)
                ));
            }
            for target in [
                r#"["../invalid.cjs",{"browser":"./browser.cjs"}]"#,
                r#"[null,"../invalid.cjs",{}]"#,
            ] {
                let target: PackageExports = serde_json::from_str(target).unwrap();
                assert!(matches!(
                    resolve_package_target(directory, &target, None, false, conditions),
                    Err(PackageTargetError::Target(_))
                ));
            }
            for target in [
                r#"{"node":[{"browser":"./browser.cjs"}],"default":"./fallback.cjs"}"#,
                r#"{"node":[[{"browser":"./browser.cjs"}],{}],"default":"./fallback.cjs"}"#,
                r#"[null,{"browser":"./browser.cjs"},"./fallback.cjs"]"#,
                r#"["../invalid.cjs",{},"./fallback.cjs"]"#,
            ] {
                let target: PackageExports = serde_json::from_str(target).unwrap();
                for imports in [false, true] {
                    assert!(matches!(
                        resolve_package_target(directory, &target, None, imports, conditions),
                        Ok(ExportsTargetResolution::Found(path))
                            if path == directory.join("fallback.cjs")
                    ));
                }
            }
            // Configuration and selected URL errors are not array fallback
            // signals. They still fail even with a valid later alternative.
            let numeric: PackageExports = serde_json::from_str(
                r#"[{"node":{"0":"./invalid.cjs","default":"./fallback.cjs"}},"./fallback.cjs"]"#,
            )
            .unwrap();
            assert!(matches!(
                resolve_package_target(directory, &numeric, None, false, conditions),
                Err(PackageTargetError::Configuration(_))
            ));
            let separator: PackageExports =
                serde_json::from_str(r#"["./%2fhidden.cjs","./fallback.cjs"]"#).unwrap();
            assert!(matches!(
                resolve_package_target(directory, &separator, None, false, conditions),
                Err(PackageTargetError::Specifier(_))
            ));
        }
    }

    #[test]
    fn commonjs_extension_and_index_probes_follow_node_order() {
        let root = tempfile::tempdir().expect("module root");
        for path in [
            "exact",
            "exact.js",
            "value.cjs",
            "value.js",
            "value.mjs",
            "data.cjs",
            "data.json",
            "data.mjs",
            "dir/index.cjs",
            "dir/index.js",
            "dir/index.json",
            "dir/index.mjs",
            "json-dir/index.cjs",
            "json-dir/index.json",
            "only-cjs.cjs",
            "only-mjs.mjs",
            "only-cjs-dir/index.cjs",
            "only-mjs-dir/index.mjs",
        ] {
            write_package_fixture(root.path(), path, "0");
        }
        let mut core = package_test_core(root.path());
        for (request, selected) in [
            ("./exact", "exact"),
            ("./value", "value.js"),
            ("./data", "data.json"),
            ("./dir", "dir/index.js"),
            ("./dir/", "dir/index.js"),
            ("./json-dir", "json-dir/index.json"),
            ("./only-cjs.cjs", "only-cjs.cjs"),
            ("./only-mjs.mjs", "only-mjs.mjs"),
        ] {
            assert_package_path(
                core.resolve_require_specifier(request).map(PathBuf::from),
                &root.path().join(selected),
            );
        }
        for request in [
            "./only-cjs",
            "./only-mjs",
            "./only-cjs-dir",
            "./only-mjs-dir",
        ] {
            assert!(
                matches!(
                    core.resolve_require_specifier(request),
                    Err(InterpreterError::ModuleResolutionFailed {
                        reason: ModuleResolutionFailureReason::ModuleNotFound,
                        ..
                    })
                ),
                "{request} must not infer .cjs or .mjs"
            );
        }
    }

    #[test]
    fn commonjs_native_addon_candidates_precede_directory_and_main_fallbacks() {
        let root = tempfile::tempdir().expect("module root");
        for (path, text) in [
            ("addon.node", "not JavaScript"),
            (
                "addon/index.js",
                "module.exports = 'wrong directory fallback';",
            ),
            (
                "node_modules/native-main/package.json",
                r#"{"main":"entry"}"#,
            ),
            ("node_modules/native-main/entry.node", "not JavaScript"),
            (
                "node_modules/native-main/index.js",
                "module.exports = 'wrong main fallback';",
            ),
            ("node_modules/native-index/index.node", "not JavaScript"),
        ] {
            write_package_fixture(root.path(), path, text);
        }
        let mut core = package_test_core(root.path());
        for (request, selected) in [
            ("./addon", "addon.node"),
            ("./addon.node", "addon.node"),
            ("native-main", "node_modules/native-main/entry.node"),
            ("native-index", "node_modules/native-index/index.node"),
        ] {
            assert_package_path(
                core.resolve_require_specifier(request).map(PathBuf::from),
                &root.path().join(selected),
            );
        }
        // Package-only ESM legacy main resolution chooses the same addon;
        // it will be refused by the loader rather than parsed as source.
        assert_package_path(
            core.resolve_bare_import_specifier("native-main"),
            &root.path().join("node_modules/native-main/entry.node"),
        );
    }

    #[test]
    fn package_conditions_augment_defaults_without_changing_the_lookup_mode() {
        let root = tempfile::tempdir().expect("module root");
        for (path, text) in [
            (
                "package.json",
                r##"{"name":"self","exports":{".":{"development":"./dev.cjs","default":"./prod.cjs"}},"imports":{"#local":{"development":"./dev.cjs","default":"./prod.cjs"},"#external":"conditional"}}"##,
            ),
            ("dev.cjs", "module.exports = 'dev';"),
            ("prod.cjs", "module.exports = 'prod';"),
            (
                "node_modules/conditional/package.json",
                r#"{"exports":{"development":{"import":"./dev.mjs","require":"./dev.cjs"},"import":"./prod.mjs","require":"./prod.cjs"}}"#,
            ),
            (
                "node_modules/conditional/dev.cjs",
                "module.exports = 'dev-require';",
            ),
            (
                "node_modules/conditional/dev.mjs",
                "export default 'dev-import';",
            ),
            (
                "node_modules/conditional/prod.cjs",
                "module.exports = 'prod-require';",
            ),
            (
                "node_modules/conditional/prod.mjs",
                "export default 'prod-import';",
            ),
            ("node_modules/legacy/value.js", "module.exports = 42;"),
            ("node_modules/legacy/dir/index.js", "module.exports = 43;"),
        ] {
            write_package_fixture(root.path(), path, text);
        }
        let mut core = package_test_core(root.path());
        assert!(
            matches!(
                core.effective_module_conditions("conditional", REQUIRE_EXPORT_CONDITIONS)
                    .unwrap(),
                std::borrow::Cow::Borrowed(_)
            ),
            "default package conditions must not allocate"
        );
        assert_package_path(
            core.resolve_bare_require_specifier("conditional"),
            &root.path().join("node_modules/conditional/prod.cjs"),
        );
        assert_package_path(
            core.resolve_bare_import_specifier("conditional"),
            &root.path().join("node_modules/conditional/prod.mjs"),
        );
        core.config.module_conditions = vec!["development".into(), "development".into()];
        for request in ["conditional", "#external"] {
            assert_package_path(
                core.resolve_bare_require_specifier(request),
                &root.path().join("node_modules/conditional/dev.cjs"),
            );
            assert_package_path(
                core.resolve_bare_import_specifier(request),
                &root.path().join("node_modules/conditional/dev.mjs"),
            );
        }
        for request in ["self", "#local"] {
            assert_package_path(
                core.resolve_bare_require_specifier(request),
                &root.path().join("dev.cjs"),
            );
            assert_package_path(
                core.resolve_bare_import_specifier(request),
                &root.path().join("dev.cjs"),
            );
        }
        // Conditions may deliberately include the other style. That changes
        // conditional-map selection, never CommonJS's file/directory probing.
        core.config.module_conditions = vec!["import".into()];
        assert_package_path(
            core.resolve_bare_require_specifier("conditional"),
            &root.path().join("node_modules/conditional/prod.mjs"),
        );
        assert_package_path(
            core.resolve_bare_require_specifier("legacy/value"),
            &root.path().join("node_modules/legacy/value.js"),
        );
        assert_package_path(
            core.resolve_bare_require_specifier("legacy/dir"),
            &root.path().join("node_modules/legacy/dir/index.js"),
        );
        core.config.module_conditions = vec!["require".into()];
        assert!(core.resolve_bare_import_specifier("legacy/value").is_err());
        assert!(core.resolve_bare_import_specifier("legacy/dir").is_err());
    }

    #[test]
    fn additional_conditions_preserve_document_order_and_package_encapsulation() {
        let root = tempfile::tempdir().expect("module root");
        for (path, text) in [
            (
                "node_modules/ordered/package.json",
                r#"{"exports":{"default":"./default.cjs","development":"./dev.cjs"}}"#,
            ),
            ("node_modules/ordered/default.cjs", "module.exports = 1;"),
            ("node_modules/ordered/dev.cjs", "module.exports = 2;"),
            (
                "node_modules/denied/package.json",
                r#"{"exports":{"development":null,"default":"./public.cjs"}}"#,
            ),
            ("node_modules/denied/public.cjs", "module.exports = 3;"),
            (
                "node_modules/escape/package.json",
                r#"{"exports":{"development":"../outside.cjs","default":"./public.cjs"}}"#,
            ),
            ("node_modules/escape/public.cjs", "module.exports = 4;"),
            ("node_modules/outside.cjs", "module.exports = 'escaped';"),
        ] {
            write_package_fixture(root.path(), path, text);
        }
        let mut core = package_test_core(root.path());
        core.config.module_conditions = vec!["development".into()];
        assert_package_path(
            core.resolve_bare_require_specifier("ordered"),
            &root.path().join("node_modules/ordered/default.cjs"),
        );
        for request in ["denied", "escape"] {
            assert!(core.resolve_bare_require_specifier(request).is_err());
            assert!(core.resolve_bare_import_specifier(request).is_err());
        }
        for conditions in [
            vec![String::new()],
            vec!["x".repeat(129)],
            vec!["dev\nprod".into()],
            vec!["dev".into(); 63],
        ] {
            core.config.module_conditions = conditions;
            let error = core
                .resolve_bare_require_specifier("ordered")
                .expect_err("invalid embedder conditions cannot be ignored");
            assert!(error.to_string().contains("module_conditions"), "{error}");
        }
    }

    #[test]
    fn module_format_uses_nearest_scope_and_stops_at_node_modules() {
        let root = tempfile::tempdir().expect("module root");
        for (path, text) in [
            ("package.json", r#"{"type":"module"}"#),
            ("common/package.json", r#"{"type":"commonjs"}"#),
            ("untyped/package.json", "{}"),
            ("node_modules/typed/package.json", r#"{"type":"module"}"#),
        ] {
            write_package_fixture(root.path(), path, text);
        }
        let core = package_test_core(root.path());
        for (path, expected) in [
            ("entry.js", Some(ParseGoal::Module)),
            ("common/nested/value.js", Some(ParseGoal::Script)),
            ("untyped/value.js", None),
            ("node_modules/loose/value.js", None),
            ("node_modules/typed/value.js", Some(ParseGoal::Module)),
        ] {
            assert_eq!(
                core.package_parse_goal_for_module(&root.path().join(path).display().to_string())
                    .expect("contained format"),
                expected,
                "{path}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn module_format_refuses_a_package_manifest_outside_the_module_root() {
        let root = tempfile::tempdir().expect("module root");
        let outside = tempfile::tempdir().expect("outside metadata");
        write_package_fixture(outside.path(), "package.json", r#"{"type":"module"}"#);
        std::os::unix::fs::symlink(
            outside.path().join("package.json"),
            root.path().join("package.json"),
        )
        .expect("manifest link");
        let core = package_test_core(root.path());
        let error = core
            .package_parse_goal_for_module(&root.path().join("entry.js").display().to_string())
            .expect_err("a format probe cannot read outside metadata");
        assert!(error.to_string().contains("escapes module root"), "{error}");
    }

    #[test]
    fn esm_private_imports_do_not_fall_back_to_installed_hash_packages() {
        for manifest in [None, Some("{}"), Some(r#"{"imports":null}"#)] {
            let root = tempfile::tempdir().expect("module root");
            if let Some(manifest) = manifest {
                write_package_fixture(root.path(), "package.json", manifest);
            }
            write_package_fixture(
                root.path(),
                "node_modules/#hidden/index.js",
                "module.exports = 8;",
            );
            let core = package_test_core(root.path());
            assert_package_path(
                core.resolve_bare_require_specifier("#hidden"),
                &root.path().join("node_modules/#hidden/index.js"),
            );
            let error = core
                .resolve_bare_import_specifier("#hidden")
                .expect_err("undefined private import");
            assert!(matches!(
                error,
                InterpreterError::ModuleResolutionFailed {
                    reason: ModuleResolutionFailureReason::PackageImportNotDefined,
                    ..
                }
            ));
        }
    }

    #[test]
    fn esm_legacy_package_subpaths_require_exact_files() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(root.path(), "node_modules/legacy/package.json", "{}");
        write_package_fixture(
            root.path(),
            "node_modules/legacy/entry.js",
            "module.exports = 2;",
        );
        write_package_fixture(
            root.path(),
            "node_modules/legacy/sub/index.js",
            "module.exports = 3;",
        );
        let core = package_test_core(root.path());
        for (request, relative) in [
            ("legacy/entry", "node_modules/legacy/entry.js"),
            ("legacy/sub", "node_modules/legacy/sub/index.js"),
            ("legacy/sub/", "node_modules/legacy/sub/index.js"),
        ] {
            assert_package_path(
                core.resolve_bare_require_specifier(request),
                &root.path().join(relative),
            );
            assert!(
                core.resolve_bare_import_specifier(request).is_err(),
                "{request}"
            );
        }
        assert_package_path(
            core.resolve_bare_import_specifier("legacy/entry.js"),
            &root.path().join("node_modules/legacy/entry.js"),
        );
    }

    #[test]
    fn esm_nearest_package_does_not_fall_back_to_another_installed_version() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(root.path(), "app/node_modules/legacy/package.json", "{}");
        write_package_fixture(
            root.path(),
            "node_modules/legacy/missing.js",
            "module.exports = 5;",
        );
        let mut core = package_test_core(root.path());
        core.current_module_specifier =
            Some(root.path().join("app/entry.mjs").display().to_string());
        assert_package_path(
            core.resolve_bare_require_specifier("legacy/missing.js"),
            &root.path().join("node_modules/legacy/missing.js"),
        );
        assert!(
            core.resolve_bare_import_specifier("legacy/missing.js")
                .is_err()
        );
    }

    #[test]
    fn esm_legacy_package_roots_keep_main_and_index_fallbacks() {
        for (manifest, relative) in [
            (r#"{"main":"entry"}"#, "entry.js"),
            (r#"{"main":"lib"}"#, "lib/index.js"),
            (r#"{"main":"missing"}"#, "index.js"),
            ("{}", "index.js"),
        ] {
            let root = tempfile::tempdir().expect("module root");
            write_package_fixture(root.path(), "node_modules/legacy/package.json", manifest);
            let entry = format!("node_modules/legacy/{relative}");
            write_package_fixture(root.path(), &entry, "module.exports = 1;");
            let core = package_test_core(root.path());
            assert_package_path(
                core.resolve_bare_import_specifier("legacy"),
                &root.path().join(&entry),
            );
            assert_package_path(
                core.resolve_bare_require_specifier("legacy"),
                &root.path().join(entry),
            );
        }
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(
            root.path(),
            "node_modules/no-manifest/index.js",
            "module.exports = 7;",
        );
        assert_package_path(
            package_test_core(root.path()).resolve_bare_import_specifier("no-manifest"),
            &root.path().join("node_modules/no-manifest/index.js"),
        );
    }

    #[test]
    fn esm_package_lookup_does_not_probe_standalone_node_modules_files() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(root.path(), "node_modules/flat.js", "module.exports = 6;");
        let core = package_test_core(root.path());
        assert_package_path(
            core.resolve_bare_require_specifier("flat"),
            &root.path().join("node_modules/flat.js"),
        );
        assert!(core.resolve_bare_import_specifier("flat").is_err());
    }

    #[test]
    fn private_external_targets_use_exact_package_subpaths_for_both_callers() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(
            root.path(),
            "package.json",
            r##"{"imports":{"#exact":"legacy/entry.js","#extension":"legacy/entry","#directory":"legacy/sub","#root":"legacy"}}"##,
        );
        write_package_fixture(
            root.path(),
            "node_modules/legacy/package.json",
            r#"{"main":"entry"}"#,
        );
        write_package_fixture(
            root.path(),
            "node_modules/legacy/entry.js",
            "module.exports = 2;",
        );
        write_package_fixture(
            root.path(),
            "node_modules/legacy/sub/index.js",
            "module.exports = 3;",
        );
        let core = package_test_core(root.path());
        for (conditions, mode) in [
            (
                REQUIRE_EXPORT_CONDITIONS,
                PackageLookupMode::CommonJs(core.config.node_builtins),
            ),
            (IMPORT_EXPORT_CONDITIONS, PackageLookupMode::PackageUrl),
        ] {
            for request in ["#exact", "#root"] {
                assert_package_path(
                    core.resolve_bare_package_specifier(request, conditions, mode),
                    &root.path().join("node_modules/legacy/entry.js"),
                );
            }
            for request in ["#extension", "#directory"] {
                let error = core
                    .resolve_bare_package_specifier(request, conditions, mode)
                    .expect_err("no file probing for imports targets");
                assert!(
                    error.to_string().contains(request),
                    "alias must remain in diagnostic"
                );
            }
        }
    }

    #[test]
    fn esm_exact_package_subpaths_decode_urls_once() {
        let root = tempfile::tempdir().expect("module root");
        for name in ["a#b.js", "a%23b.js", "é.js"] {
            write_package_fixture(
                root.path(),
                &format!("node_modules/legacy/{name}"),
                "module.exports = 9;",
            );
        }
        let core = package_test_core(root.path());
        for (request, name) in [
            ("legacy/a%23b.js", "a#b.js"),
            ("legacy/a%2523b.js", "a%23b.js"),
            ("legacy/%C3%A9.js?query#fragment", "é.js"),
            ("legacy//a%23b.js", "a#b.js"),
        ] {
            assert_package_path(
                core.resolve_bare_import_specifier(request),
                &root.path().join("node_modules/legacy").join(name),
            );
        }
        for request in [
            "legacy/a%2fb.js",
            "legacy/a%5cb.js",
            "legacy/%00.js",
            "legacy/%ff.js",
        ] {
            assert!(
                core.resolve_bare_import_specifier(request).is_err(),
                "{request}"
            );
        }
    }

    #[test]
    fn package_conditions_still_select_distinct_import_and_require_entries() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(
            root.path(),
            "node_modules/dual/package.json",
            r#"{"exports":{"import":"./import.mjs","require":"./require.cjs"}}"#,
        );
        write_package_fixture(
            root.path(),
            "node_modules/dual/import.mjs",
            "export default 1;",
        );
        write_package_fixture(
            root.path(),
            "node_modules/dual/require.cjs",
            "module.exports = 2;",
        );
        let core = package_test_core(root.path());
        assert_package_path(
            core.resolve_bare_import_specifier("dual"),
            &root.path().join("node_modules/dual/import.mjs"),
        );
        assert_package_path(
            core.resolve_bare_require_specifier("dual"),
            &root.path().join("node_modules/dual/require.cjs"),
        );
    }

    #[cfg(unix)]
    #[test]
    fn package_manifest_symlink_escape_is_rejected_before_json_parsing() {
        let root = tempfile::tempdir().expect("module root");
        let outside = tempfile::tempdir().expect("outside root");
        write_package_fixture(
            root.path(),
            "node_modules/escape/entry.cjs",
            "module.exports = 1;",
        );
        write_package_fixture(
            outside.path(),
            "manifest.json",
            "not JSON: must not be parsed",
        );
        let outside_manifest = outside.path().join("manifest.json");
        std::os::unix::fs::symlink(
            &outside_manifest,
            root.path().join("node_modules/escape/package.json"),
        )
        .expect("manifest symlink");
        let core = package_test_core(root.path());
        let expected = core
            .canonicalize_module_candidate("escape", &outside_manifest)
            .expect_err("outside manifest must fail containment")
            .to_string();
        for (conditions, mode) in [
            (
                REQUIRE_EXPORT_CONDITIONS,
                PackageLookupMode::CommonJs(core.config.node_builtins),
            ),
            (IMPORT_EXPORT_CONDITIONS, PackageLookupMode::PackageUrl),
        ] {
            let actual = core
                .resolve_bare_package_specifier("escape", conditions, mode)
                .expect_err("must reject the manifest before parsing it");
            assert_eq!(actual.to_string(), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn node_modules_directory_symlink_cannot_supply_outside_metadata() {
        let root = tempfile::tempdir().expect("module root");
        let outside = tempfile::tempdir().expect("outside root");
        write_package_fixture(outside.path(), "escape/package.json", "not JSON");
        std::os::unix::fs::symlink(outside.path(), root.path().join("node_modules"))
            .expect("node_modules symlink");
        let core = package_test_core(root.path());
        let expected = core
            .canonicalize_module_candidate("escape", &outside.path().join("escape/package.json"))
            .expect_err("outside metadata must fail containment")
            .to_string();
        assert_eq!(
            core.resolve_bare_require_specifier("escape")
                .expect_err("outside node_modules manifest")
                .to_string(),
            expected
        );
    }

    #[cfg(unix)]
    #[test]
    fn in_root_manifest_symlink_keeps_targets_relative_to_the_package() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(
            root.path(),
            "manifests/shared.json",
            r#"{"exports":"./entry.cjs"}"#,
        );
        write_package_fixture(
            root.path(),
            "node_modules/linked/entry.cjs",
            "module.exports = 42;",
        );
        std::os::unix::fs::symlink(
            root.path().join("manifests/shared.json"),
            root.path().join("node_modules/linked/package.json"),
        )
        .expect("contained manifest symlink");
        let core = package_test_core(root.path());
        for (conditions, mode) in [
            (
                REQUIRE_EXPORT_CONDITIONS,
                PackageLookupMode::CommonJs(core.config.node_builtins),
            ),
            (IMPORT_EXPORT_CONDITIONS, PackageLookupMode::PackageUrl),
        ] {
            assert_eq!(
                core.resolve_bare_package_specifier("linked", conditions, mode)
                    .expect("contained manifest must remain usable")
                    .canonicalize()
                    .expect("resolved module"),
                root.path()
                    .join("node_modules/linked/entry.cjs")
                    .canonicalize()
                    .expect("expected module")
            );
        }
    }

    #[test]
    fn package_manifest_reader_preserves_size_and_parse_errors() {
        let root = tempfile::tempdir().expect("module root");
        write_package_fixture(root.path(), "bad/package.json", "{");
        write_package_fixture(
            root.path(),
            "large/package.json",
            &" ".repeat(MAX_PACKAGE_MANIFEST_BYTES as usize + 1),
        );
        let core = package_test_core(root.path());
        let bad = core
            .read_contained_package_manifest("bad", &root.path().join("bad"))
            .expect_err("malformed JSON must not be treated as a missing manifest");
        assert!(bad.to_string().contains("invalid"));
        let large = core
            .read_contained_package_manifest("large", &root.path().join("large"))
            .expect_err("oversized metadata must not be treated as missing");
        assert!(large.to_string().contains("exceeds"));
        assert!(
            core.read_contained_package_manifest("absent", &root.path().join("absent"))
                .expect("a missing manifest remains optional")
                .is_none()
        );
    }

    fn exports(json: &str) -> PackageExports {
        serde_json::from_str(json).expect("exports JSON")
    }

    #[test]
    fn package_target_fixtures_preserve_selection_and_fatal_errors() {
        #[derive(Deserialize)]
        struct Case {
            id: String,
            target: String,
            capture: Option<String>,
            value: Option<String>,
            error: Option<String>,
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../../tests/fixtures/package_target_validation.json"
        ))
        .expect("shared Node target fixtures");
        assert_eq!(cases.len(), 52);
        let package_dir = Path::new("/pkg");
        for case in cases {
            for conditions in [REQUIRE_EXPORT_CONDITIONS, IMPORT_EXPORT_CONDITIONS] {
                for imports in [false, true] {
                    let (key, request) = match (&case.capture, imports) {
                        (None, false) => (".", ".".to_string()),
                        (None, true) => ("#x", "#x".to_string()),
                        (Some(capture), false) => ("./*", format!("./{capture}")),
                        (Some(capture), true) => ("#x/*", format!("#x/{capture}")),
                    };
                    // Keep the original target JSON, including property order.
                    let mapping = PackageExports::Map(vec![(key.into(), exports(&case.target))]);
                    let actual = if imports {
                        resolve_package_imports_target(package_dir, &request, &mapping, conditions)
                    } else {
                        resolve_package_exports(package_dir, &request, &mapping, conditions)
                            .map(ExportsTargetResolution::Found)
                    };
                    let context = format!("{} {conditions:?} imports={imports}", case.id);
                    match (&case.value, &case.error) {
                        (Some(file), None) => assert_eq!(
                            actual,
                            Ok(ExportsTargetResolution::Found(package_dir.join(file))),
                            "{context}"
                        ),
                        (None, Some(expected)) => {
                            let error = actual.expect_err(&context);
                            let expected = if expected == "excluded" {
                                if imports {
                                    "ERR_PACKAGE_IMPORT_NOT_DEFINED"
                                } else {
                                    "ERR_PACKAGE_PATH_NOT_EXPORTED"
                                }
                            } else {
                                expected.as_str()
                            };
                            for style in [ImportStyle::Require, ImportStyle::Import] {
                                assert_eq!(
                                    error.guest_error_code(style),
                                    expected,
                                    "{context}: {error}"
                                );
                            }
                        }
                        _ => panic!("fixture must specify exactly one outcome: {context}"),
                    }
                }
            }
        }
    }

    #[test]
    fn pattern_segment_scan_is_bounded_and_decodes_only_once() {
        for value in [
            ".",
            "..",
            "node_modules",
            "NODE_MODULES",
            "%2E",
            "%2e%2E",
            "%6Eode_modules",
            "a%2f..%5cb",
            "a/./b",
            "a\\node_modules\\b",
            "a?ignored/../b",
            "a#ignored/node_modules/b",
            "node_modules\\other_text_too_long",
        ] {
            assert!(has_forbidden_package_segment(value), "{value}");
        }
        for value in [
            "",
            "...",
            "..cjs",
            "a..",
            "node_modules_extra",
            "not_node_modules",
            "%252e%252e",
            "%256eode_modules",
            "%",
            "%ff",
            "%zz",
            "a%2fb",
            "a?x=node_modules",
            "a#node_modules",
        ] {
            assert!(!has_forbidden_package_segment(value), "{value}");
        }
        let long = "x".repeat(16_384);
        assert!(!has_forbidden_package_segment(&long));
        assert!(!has_forbidden_package_segment(&format!(
            "node_modules{long}"
        )));
        assert!(has_forbidden_package_segment(&format!(
            "{long}/node_modules"
        )));
        assert!(!has_forbidden_package_segment(&format!("{long}/..cjs")));
    }

    #[test]
    fn substituted_escape_cannot_escape_the_package_or_select_a_fallback() {
        // Node's literal-target validation does not catch traversal assembled
        // across a percent escape and '*'. Keep this engine's existing strict
        // decoded containment, now fatal rather than selecting another module.
        // This is a containment regression, not a Node-equivalence fixture.
        for target in ["./%*", "./%2*", "./%6*", "./node_*", "./pre/*"] {
            let capture = match target {
                "./%*" => "2e%2e/outside.cjs",
                "./%2*" => "e/outside.cjs",
                "./%6*" => "eode_modules/outside.cjs",
                "./node_*" => "modules/outside.cjs",
                _ => "../outside.cjs",
            };
            let alternatives = PackageExports::Alternatives(vec![
                PackageExports::Target(target.into()),
                PackageExports::Target("./fallback.cjs".into()),
            ]);
            for conditions in [REQUIRE_EXPORT_CONDITIONS, IMPORT_EXPORT_CONDITIONS] {
                for imports in [false, true] {
                    let error = resolve_package_target(
                        Path::new("/pkg"),
                        &alternatives,
                        Some(capture),
                        imports,
                        conditions,
                    )
                    .expect_err("cannot hide an invalid subpath behind fallback");
                    assert!(
                        matches!(error, PackageTargetError::Specifier(_)),
                        "{target}: {error}"
                    );
                }
            }
        }
    }

    #[test]
    fn manifest_json_fixtures_select_the_node_reference_files() {
        #[derive(Deserialize)]
        struct Case {
            id: String,
            manifest: String,
            specifier: String,
            require: String,
            import: String,
        }
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../../tests/fixtures/package_manifest_json.json"
        ))
        .expect("shared Node reference fixtures");
        assert_eq!(cases.len(), 12);
        for case in cases {
            let root = tempfile::tempdir().expect("module root");
            let directory = root.path().join("node_modules/pkg");
            write_package_fixture(root.path(), "node_modules/pkg/package.json", &case.manifest);
            for name in [
                "first.cjs",
                "last.cjs",
                "require.cjs",
                "import.cjs",
                "index.js",
            ] {
                write_package_fixture(&directory, name, "module.exports = 1;");
            }
            let mut core = package_test_core(root.path());
            core.current_module_specifier = Some(directory.join("probe.cjs").display().to_string());
            for (conditions, mode, expected) in [
                (
                    REQUIRE_EXPORT_CONDITIONS,
                    PackageLookupMode::CommonJs(core.config.node_builtins),
                    &case.require,
                ),
                (
                    IMPORT_EXPORT_CONDITIONS,
                    PackageLookupMode::PackageUrl,
                    &case.import,
                ),
            ] {
                let actual = core
                    .resolve_bare_package_specifier(&case.specifier, conditions, mode)
                    .unwrap_or_else(|error| panic!("{} {conditions:?}: {error}", case.id));
                assert_eq!(
                    actual.canonicalize().expect("resolved file"),
                    directory
                        .join(expected)
                        .canonicalize()
                        .expect("expected file"),
                    "{} {conditions:?}",
                    case.id
                );
            }
        }
    }

    #[test]
    fn duplicate_mapping_keys_can_revoke_or_invalidate_an_earlier_target() {
        for last in ["null", "false", "5", "{}", "[]"] {
            let json = format!(r#"{{"node":"./first.cjs","node":{last}}}"#);
            assert!(resolve(&json, ".").is_err(), "{json}");
            let json = format!(r##"{{"#x":"./first.cjs","#x":{last}}}"##);
            assert!(import_target(&json, "#x").is_err(), "{json}");
        }
        let PackageExports::Map(entries) =
            exports(r#"{"node":"./old.cjs","default":"./fallback.cjs","node":"./new.cjs"}"#)
        else {
            panic!("ordered mapping");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0],
            (
                "node".to_string(),
                PackageExports::Target("./new.cjs".into())
            )
        );
        assert_eq!(entries[1].0, "default");
    }

    #[test]
    fn package_manifest_bom_does_not_relax_size_or_json_validation() {
        let root = tempfile::tempdir().expect("module root");
        let mut bounded = "\u{feff}{}".to_string();
        bounded.push_str(&" ".repeat(MAX_PACKAGE_MANIFEST_BYTES as usize - bounded.len()));
        write_package_fixture(root.path(), "bounded/package.json", &bounded);
        read_package_manifest(&root.path().join("bounded")).expect("one BOM within byte cap");
        bounded.push(' ');
        write_package_fixture(root.path(), "oversize/package.json", &bounded);
        assert!(
            read_package_manifest(&root.path().join("oversize"))
                .expect_err("BOM bytes count against the original cap")
                .contains("exceeds")
        );
        for (index, source) in [
            "\u{feff}\u{feff}{}",
            " \u{feff}{}",
            "\u{feff}{",
            "\u{feff}{}x",
        ]
        .iter()
        .enumerate()
        {
            let name = format!("invalid-{index}");
            write_package_fixture(root.path(), &format!("{name}/package.json"), source);
            assert!(
                read_package_manifest(&root.path().join(name)).is_err(),
                "{source:?}"
            );
        }
    }

    fn resolve(json: &str, subpath: &str) -> Result<PathBuf, String> {
        resolve_package_exports(
            Path::new("/pkg"),
            subpath,
            &exports(json),
            REQUIRE_EXPORT_CONDITIONS,
        )
        .map_err(|reason| reason.to_string())
    }

    #[test]
    fn node_condition_keywords_follow_the_document_order_for_both_load_styles() {
        let package = Path::new("/pkg");
        for keyword in ["node-addons", "module-sync"] {
            let first = exports(&format!(
                r#"{{"{keyword}":"./selected.js","require":"./cjs.cjs","import":"./esm.mjs","default":"./web.js"}}"#
            ));
            let last = exports(&format!(
                r#"{{"default":"./fallback.js","{keyword}":"./late.js"}}"#
            ));
            for conditions in [REQUIRE_EXPORT_CONDITIONS, IMPORT_EXPORT_CONDITIONS] {
                assert_eq!(
                    resolve_package_exports(package, ".", &first, conditions).unwrap(),
                    package.join("selected.js")
                );
                assert_eq!(
                    resolve_package_exports(package, ".", &last, conditions).unwrap(),
                    package.join("fallback.js")
                );
            }
            for (conditions, expected) in [
                (["browser", "require"], "cjs.cjs"),
                (["browser", "import"], "esm.mjs"),
            ] {
                assert_eq!(
                    resolve_package_exports(package, ".", &first, &conditions).unwrap(),
                    package.join(expected)
                );
            }
        }
    }

    #[test]
    fn exports_conditions_follow_document_order_not_key_order() {
        // Sorted, "default" would precede "require"; Node honours the author's order.
        assert_eq!(
            resolve(r#"{"require": "./r.js", "default": "./d.js"}"#, "."),
            Ok(PathBuf::from("/pkg/r.js"))
        );
        assert_eq!(
            resolve(r#"{"default": "./d.js", "require": "./r.js"}"#, "."),
            Ok(PathBuf::from("/pkg/d.js"))
        );
        assert_eq!(
            resolve(
                r#"{"import": "./i.mjs", "node": {"require": "./n.js"}}"#,
                "."
            ),
            Ok(PathBuf::from("/pkg/n.js"))
        );
    }

    #[test]
    fn exports_subpaths_patterns_and_exclusions() {
        let map = r#"{
            ".": "./main.js",
            "./feature": {"require": "./feature.cjs"},
            "./utils/*": "./src/utils/*.js",
            "./utils/private/*": null
        }"#;
        assert_eq!(resolve(map, "."), Ok(PathBuf::from("/pkg/main.js")));
        assert_eq!(
            resolve(map, "./feature"),
            Ok(PathBuf::from("/pkg/feature.cjs"))
        );
        assert_eq!(
            resolve(map, "./utils/strings"),
            Ok(PathBuf::from("/pkg/src/utils/strings.js"))
        );
        // The longer pattern base wins, and its null excludes the subpath.
        assert!(resolve(map, "./utils/private/key").is_err());
        // A file that exists but is not exported stays unreachable.
        assert!(resolve(map, "./main.js").is_err());
        // A string or conditions object exports only ".".
        assert!(resolve(r#""./main.js""#, "./other").is_err());
    }

    #[test]
    fn exports_targets_cannot_leave_the_package() {
        assert!(resolve(r#"{".": "../escape.js"}"#, ".").is_err());
        assert!(resolve(r#"{"./*": "./*.js"}"#, "./../escape").is_err());
        assert!(resolve(r#"{"./*": "./*.js"}"#, "./node_modules/x").is_err());
        assert!(resolve(r#"{".": "./lib/", "./x": 5}"#, "./x").is_err());
    }

    #[test]
    fn exports_alternatives_take_the_first_valid_target() {
        assert_eq!(
            resolve(r#"{".": ["bad-no-dot-slash", "./ok.js"]}"#, "."),
            Ok(PathBuf::from("/pkg/ok.js"))
        );
        assert!(resolve(r#"{".": ["bad"]}"#, ".").is_err());
    }

    #[test]
    fn mixed_subpath_and_condition_keys_are_refused() {
        assert!(resolve(r#"{".": "./a.js", "require": "./b.js"}"#, ".").is_err());
    }

    #[test]
    fn package_specifiers_split_into_name_and_subpath() {
        assert_eq!(split_package_specifier("lodash"), Some(("lodash", "")));
        assert_eq!(
            split_package_specifier("lodash/fp"),
            Some(("lodash", "/fp"))
        );
        assert_eq!(
            split_package_specifier("@scope/pkg"),
            Some(("@scope/pkg", ""))
        );
        assert_eq!(
            split_package_specifier("@scope/pkg/deep/file"),
            Some(("@scope/pkg", "/deep/file"))
        );
        assert_eq!(split_package_specifier("@scope"), None);
        assert_eq!(split_package_specifier("@scope/"), None);
        assert_eq!(split_package_specifier(".hidden"), None);
        assert_eq!(split_package_specifier("bad%name"), None);
    }

    fn import_target(json: &str, specifier: &str) -> Result<ExportsTargetResolution, String> {
        resolve_package_imports_target(
            Path::new("/pkg"),
            specifier,
            &exports(json),
            REQUIRE_EXPORT_CONDITIONS,
        )
        .map_err(|reason| reason.to_string())
    }

    #[test]
    fn imports_select_exact_keys_and_most_specific_patterns() {
        let map = r##"{
            "#x/*": "./general/*.cjs",
            "#x/*.json": "./data/*.json",
            "#x/special/*": "./special/*.cjs",
            "#x/exact": "./exact.cjs",
            "#x/private/*": null
        }"##;
        for (request, target) in [
            ("#x/exact", "/pkg/exact.cjs"),
            ("#x/a.json", "/pkg/data/a.json"),
            ("#x/special/a", "/pkg/special/a.cjs"),
            ("#x/a", "/pkg/general/a.cjs"),
        ] {
            assert_eq!(
                import_target(map, request),
                Ok(ExportsTargetResolution::Found(target.into()))
            );
        }
        assert!(import_target(map, "#x/private/secret").is_err());
        assert!(import_target(map, "#missing").is_err());
    }

    #[test]
    fn imports_conditions_and_array_alternatives_share_exports_semantics() {
        assert_eq!(
            import_target(
                r##"{"#x":{"default":"./first.cjs","require":"./second.cjs"}}"##,
                "#x"
            ),
            Ok(ExportsTargetResolution::Found("/pkg/first.cjs".into()))
        );
        assert_eq!(
            import_target(
                r##"{"#x":[null,"../invalid",{"browser":"./wrong.cjs"},{"node":{"require":"./right.cjs"}}]}"##,
                "#x"
            ),
            Ok(ExportsTargetResolution::Found("/pkg/right.cjs".into()))
        );
        assert_eq!(
            resolve(r#"[null,"./right.cjs"]"#, "."),
            Ok("/pkg/right.cjs".into())
        );
        assert!(import_target(r##"{"#x":[]}"##, "#x").is_err());
        assert!(import_target(r##"{"#x":{"browser":"./wrong.cjs"}}"##, "#x").is_err());
    }

    #[test]
    fn only_imports_can_select_external_package_targets() {
        assert_eq!(
            import_target(r##"{"#dep/*":"@scope/dependency/*"}"##, "#dep/feature"),
            Ok(ExportsTargetResolution::Package(
                "@scope/dependency/feature".to_string()
            ))
        );
        // Target selection does not examine the filesystem or try fallbacks
        // after selecting a syntactically valid but possibly absent package.
        assert_eq!(
            import_target(r##"{"#dep":["missing-package","./fallback.cjs"]}"##, "#dep"),
            Ok(ExportsTargetResolution::Package(
                "missing-package".to_string()
            ))
        );
        assert!(resolve(r#""@scope/dependency/feature""#, ".").is_err());
        assert!(import_target(r##"{"#x":"node:path"}"##, "#x").is_err());
    }

    #[test]
    fn package_url_paths_decode_once_and_drop_query_and_fragment() {
        for (url_path, file) in [
            ("lib/%76alue.cjs?query#fragment", "/pkg/lib/value.cjs"),
            ("lib/%C3%A9.cjs", "/pkg/lib/é.cjs"),
            ("lib/%252e.cjs", "/pkg/lib/%2e.cjs"),
            ("lib/a%23b.cjs", "/pkg/lib/a#b.cjs"),
        ] {
            assert_eq!(
                package_relative_target(Path::new("/pkg"), url_path),
                Ok(file.into())
            );
        }
    }

    #[test]
    fn package_url_targets_refuse_encoded_traversal_separators_and_invalid_utf8() {
        for target in [
            "../escape.cjs",
            "%2e%2e/escape.cjs",
            ".%2e/escape.cjs",
            "%2e./escape.cjs",
            "node_modules/x.cjs",
            "%6eode_modules/x.cjs",
            "x%2fy.cjs",
            "x%5cy.cjs",
            "x\\y.cjs",
            "%ff.cjs",
            "%00.cjs",
            "%zz.cjs",
            "%",
            "",
        ] {
            assert!(
                package_relative_target(Path::new("/pkg"), target).is_err(),
                "{target}"
            );
        }
        assert!(import_target(r##"{"#x":"../escape.cjs"}"##, "#x").is_err());
        assert!(import_target(r##"{"#x":"file:///tmp/escape.cjs"}"##, "#x").is_err());
    }

    #[test]
    fn invalid_private_names_and_non_object_maps_cannot_select_targets() {
        for request in ["#", "#/x", "#x/"] {
            assert!(import_target(r##"{"#*":"./*.cjs"}"##, request).is_err());
        }
        for map in ["null", "5", r#""./value.cjs""#, "[]"] {
            assert!(import_target(map, "#x").is_err());
        }
    }

    #[test]
    fn a_module_is_public_unless_it_is_data_or_may_have_been_written_bd_ofic9() {
        use RuntimeCapability::{FsRead, FsWrite, ProcessSpawn};
        let origin =
            |root: &str, granted: &[RuntimeCapability], files: Option<&str>, path: &str| {
                let mut config = InterpreterConfig::quickjs_defaults();
                config.canonical_module_root = Some(PathBuf::from(root));
                config.granted_capabilities.extend(granted);
                config.host_file_root = files.map(PathBuf::from);
                InterpreterCore::new(config, "module-origin-test").module_file_origin(path)
            };
        for (path, expected) in [
            ("/app/lib.js", LoadedFrom::Program),
            ("/app/lib.mjs", LoadedFrom::Program),
            ("/app/types.ts", LoadedFrom::Program),
            ("/app/data.json", LoadedFrom::Host),
            ("/app/.env", LoadedFrom::Host),
            ("/app/key.pem", LoadedFrom::Host),
            ("/app/LICENSE", LoadedFrom::Host),
            ("/app/my_node_modules/data.json", LoadedFrom::Host),
            ("/app/node_modules/p/index.js", LoadedFrom::Program),
            ("/app/node_modules/p/table.json", LoadedFrom::Program),
            ("/app/node_modules/p/bin/run", LoadedFrom::Program),
        ] {
            assert_eq!(origin("/app", &[], None, path), expected, "{path}");
            assert_eq!(origin("/app", &[FsRead], None, path), expected, "{path}");
            // The folder of `fs` is known, and loading from it marks the run.
            assert_eq!(
                origin("/app", &[FsWrite], Some("/files"), path),
                expected,
                "{path}"
            );
            for (granted, files) in [
                (FsWrite, None),
                (ProcessSpawn, None),
                (ProcessSpawn, Some("/files")),
            ] {
                assert_eq!(
                    origin("/app", &[granted], files, path),
                    LoadedFrom::Host,
                    "{granted:?} {files:?} {path}"
                );
            }
        }
        // A program that is a package itself has its own data beside it.
        assert_eq!(
            origin(
                "/x/node_modules/app",
                &[],
                None,
                "/x/node_modules/app/d.json"
            ),
            LoadedFrom::Host
        );
    }
}
