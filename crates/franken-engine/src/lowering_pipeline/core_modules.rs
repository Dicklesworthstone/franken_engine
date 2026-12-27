//! `constants`, `dns`, `http2`, `v8` and `worker_threads` (bd-c7uks),
//! `module` (bd-9qapu), and `http` (bd-m7mgf).
//!
//! Packages load these modules for a table, a flag or a class: `graceful-fs`
//! reads `constants`, `koa` asks `v8` whether it builds a snapshot, `pino` asks
//! `worker_threads` whether it runs on the main thread, `@babel/core` asks
//! `module` for the names of the core modules. The engine has no name lookup
//! for programs, no HTTP/2, no V8, no threads and no replaceable loader. Each
//! source says what it answers, and refuses the rest when it is called. Only
//! `http` leads to a host effect, by the native functions that it is given.
//!
//! As with `process`, a program's `require` of one stays a runtime load in
//! every goal, so its files and imports share one object.

use super::NativeModuleSource;
use crate::module_resolver::NativeBuiltinModule;

/// Loads one of the few core modules that these sources read from.
const DEPENDENCY_INTRINSIC: &str = "%NativeCoreDependency";
pub(super) const PLACEHOLDERS: [(&str, &str); 1] =
    [("__franken_core_dependency", DEPENDENCY_INTRINSIC)];

pub(super) fn intrinsic_capability(name: &str) -> Option<&'static str> {
    (name == DEPENDENCY_INTRINSIC).then_some("builtin:NativeCoreDependency")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CoreModule {
    Constants,
    Dns,
    Http,
    Http2,
    Module,
    V8,
    WorkerThreads,
}

struct Entry {
    binding: &'static str,
    wrapper: &'static str,
    source: &'static str,
    syntax: NativeModuleSource,
    /// The globals that the source reads.
    globals: &'static [&'static str],
}

macro_rules! entry {
    ($name:literal, $file:literal, $globals:expr) => {
        Entry {
            binding: concat!("%", $name, "_module"),
            wrapper: concat!("module.exports = require('", $name, "');"),
            source: include_str!($file),
            syntax: NativeModuleSource::new(concat!("franken:", $name), include_str!($file)),
            globals: $globals,
        }
    };
}

static CONSTANTS: Entry = entry!("constants", "constants_module.js", &["Object"]);
static DNS: Entry = entry!(
    "dns",
    "dns_module.js",
    &[
        "Array",
        "Error",
        "Number",
        "Object",
        "Promise",
        "RangeError",
        "String",
        "TypeError",
        "WeakMap"
    ]
);
static HTTP: Entry = entry!(
    "http",
    "http_module.js",
    &[
        "Array",
        "Boolean",
        "Buffer",
        "Date",
        "Error",
        "Math",
        "Number",
        "Object",
        "Promise",
        "RangeError",
        "Set",
        "String",
        "Symbol",
        "TypeError",
        "Uint8Array"
    ]
);
static HTTP2: Entry = entry!(
    "http2",
    "http2_module.js",
    &[
        "ArrayBuffer",
        "Buffer",
        "Number",
        "Object",
        "RangeError",
        "String",
        "Symbol",
        "TypeError"
    ]
);
static MODULE: Entry = entry!(
    "module",
    "module_module.js",
    &["Object", "Set", "TypeError"]
);
static V8: Entry = entry!("v8", "v8_module.js", &["Error", "TypeError"]);
static WORKER_THREADS: Entry = entry!(
    "worker_threads",
    "worker_threads_module.js",
    &[
        "Boolean",
        "DOMException",
        "Error",
        "Event",
        "EventTarget",
        "Map",
        "Math",
        "Number",
        "Object",
        "Set",
        "String",
        "Symbol",
        "TypeError",
        "WeakMap",
        "WeakSet",
        "structuredClone"
    ]
);

impl CoreModule {
    #[cfg(test)]
    pub(super) const ALL: [Self; 7] = [
        Self::Constants,
        Self::Dns,
        Self::Http,
        Self::Http2,
        Self::Module,
        Self::V8,
        Self::WorkerThreads,
    ];

    /// The module, and the member of it that a submodule is.
    pub(super) fn of(native: NativeBuiltinModule) -> Option<(Self, Option<&'static str>)> {
        match native {
            NativeBuiltinModule::Constants => Some((Self::Constants, None)),
            NativeBuiltinModule::Dns => Some((Self::Dns, None)),
            NativeBuiltinModule::DnsPromises => Some((Self::Dns, Some("promises"))),
            NativeBuiltinModule::Http => Some((Self::Http, None)),
            NativeBuiltinModule::Http2 => Some((Self::Http2, None)),
            NativeBuiltinModule::Module => Some((Self::Module, None)),
            NativeBuiltinModule::V8 => Some((Self::V8, None)),
            NativeBuiltinModule::WorkerThreads => Some((Self::WorkerThreads, None)),
            _ => None,
        }
    }

    fn entry(self) -> &'static Entry {
        match self {
            Self::Constants => &CONSTANTS,
            Self::Dns => &DNS,
            Self::Http => &HTTP,
            Self::Http2 => &HTTP2,
            Self::Module => &MODULE,
            Self::V8 => &V8,
            Self::WorkerThreads => &WORKER_THREADS,
        }
    }

    pub(super) fn binding(self) -> &'static str {
        self.entry().binding
    }

    pub(super) fn wrapper(self) -> &'static str {
        self.entry().wrapper
    }

    pub(super) fn source(self) -> &'static str {
        self.entry().source
    }

    pub(super) fn syntax(self) -> &'static NativeModuleSource {
        &self.entry().syntax
    }

    pub(super) fn globals(self) -> &'static [&'static str] {
        self.entry().globals
    }
}

pub(super) fn is_binding(name: &str) -> bool {
    [
        &CONSTANTS,
        &DNS,
        &HTTP,
        &HTTP2,
        &MODULE,
        &V8,
        &WORKER_THREADS,
    ]
    .iter()
    .any(|entry| entry.binding == name)
}

/// The named exports, in Node's order. `constants` lacks the version and the
/// two cipher lists of OpenSSL, which this engine does not have.
pub(crate) fn core_module_export_names(native: NativeBuiltinModule) -> Vec<&'static str> {
    let names = match native {
        NativeBuiltinModule::Constants => CONSTANTS_EXPORTS,
        NativeBuiltinModule::Dns => DNS_EXPORTS,
        NativeBuiltinModule::DnsPromises => DNS_PROMISES_EXPORTS,
        NativeBuiltinModule::Http => HTTP_EXPORTS,
        NativeBuiltinModule::Http2 => HTTP2_EXPORTS,
        NativeBuiltinModule::Module => MODULE_EXPORTS,
        NativeBuiltinModule::V8 => V8_EXPORTS,
        NativeBuiltinModule::WorkerThreads => WORKER_THREADS_EXPORTS,
        _ => "",
    };
    names.split_whitespace().collect()
}

const DNS_EXPORTS: &str = "\
    lookup lookupService Resolver getDefaultResultOrder setDefaultResultOrder setServers \
    ADDRCONFIG ALL V4MAPPED NODATA FORMERR SERVFAIL NOTFOUND NOTIMP REFUSED BADQUERY BADNAME \
    BADFAMILY BADRESP CONNREFUSED TIMEOUT EOF FILE NOMEM DESTRUCTION BADSTR BADFLAGS NONAME \
    BADHINTS NOTINITIALIZED LOADIPHLPAPI ADDRGETNETWORKPARAMS CANCELLED getServers resolve \
    resolve4 resolve6 resolveAny resolveCaa resolveCname resolveMx resolveNaptr resolveNs \
    resolvePtr resolveSoa resolveSrv resolveTlsa resolveTxt reverse promises \
";
const DNS_PROMISES_EXPORTS: &str = "\
    lookup lookupService Resolver getDefaultResultOrder setDefaultResultOrder setServers \
    NODATA FORMERR SERVFAIL NOTFOUND NOTIMP REFUSED BADQUERY BADNAME BADFAMILY BADRESP \
    CONNREFUSED TIMEOUT EOF FILE NOMEM DESTRUCTION BADSTR BADFLAGS NONAME BADHINTS \
    NOTINITIALIZED LOADIPHLPAPI ADDRGETNETWORKPARAMS CANCELLED getServers resolve resolve4 \
    resolve6 resolveAny resolveCaa resolveCname resolveMx resolveNaptr resolveNs resolvePtr \
    resolveSoa resolveSrv resolveTlsa resolveTxt reverse \
";
const HTTP_EXPORTS: &str = "\
    METHODS STATUS_CODES Agent ClientRequest IncomingMessage OutgoingMessage Server \
    ServerResponse createServer validateHeaderName validateHeaderValue get request \
    setMaxIdleHTTPParsers maxHeaderSize globalAgent \
";
const HTTP2_EXPORTS: &str = "\
    connect constants createServer createSecureServer getDefaultSettings getPackedSettings \
    getUnpackedSettings performServerHandshake sensitiveHeaders Http2ServerRequest \
    Http2ServerResponse \
";
const MODULE_EXPORTS: &str = "\
    _cache _pathCache _extensions globalPaths wrapper wrap isBuiltin _nodeModulePaths _load \
    _resolveFilename createRequire syncBuiltinESMExports Module registerHooks builtinModules \
    register constants enableCompileCache findPackageJSON flushCompileCache getCompileCacheDir \
    findSourceMap \
";
const V8_EXPORTS: &str = "\
    cachedDataVersionTag getHeapSnapshot getHeapStatistics getHeapSpaceStatistics \
    getHeapCodeStatistics getCppHeapStatistics setFlagsFromString Serializer Deserializer \
    DefaultSerializer DefaultDeserializer deserialize takeCoverage stopCoverage serialize \
    writeHeapSnapshot promiseHooks queryObjects startupSnapshot setHeapSnapshotNearHeapLimit \
    GCProfiler isStringOneByteRepresentation \
";
const WORKER_THREADS_EXPORTS: &str = "\
    isInternalThread isMainThread MessagePort MessageChannel markAsUncloneable \
    markAsUntransferable isMarkedAsUntransferable receiveMessageOnPort resourceLimits \
    postMessageToThread threadId threadName SHARE_ENV Worker parentPort workerData \
    BroadcastChannel setEnvironmentData getEnvironmentData \
";
const CONSTANTS_EXPORTS: &str = "\
    RTLD_LAZY RTLD_NOW RTLD_GLOBAL RTLD_LOCAL RTLD_DEEPBIND E2BIG EACCES EADDRINUSE \
    EADDRNOTAVAIL EAFNOSUPPORT EAGAIN EALREADY EBADF EBADMSG EBUSY ECANCELED ECHILD \
    ECONNABORTED ECONNREFUSED ECONNRESET EDEADLK EDESTADDRREQ EDOM EDQUOT EEXIST EFAULT \
    EFBIG EHOSTUNREACH EIDRM EILSEQ EINPROGRESS EINTR EINVAL EIO EISCONN EISDIR ELOOP EMFILE \
    EMLINK EMSGSIZE EMULTIHOP ENAMETOOLONG ENETDOWN ENETRESET ENETUNREACH ENFILE ENOBUFS \
    ENODATA ENODEV ENOENT ENOEXEC ENOLCK ENOLINK ENOMEM ENOMSG ENOPROTOOPT ENOSPC ENOSR \
    ENOSTR ENOSYS ENOTCONN ENOTDIR ENOTEMPTY ENOTSOCK ENOTSUP ENOTTY ENXIO EOPNOTSUPP \
    EOVERFLOW EPERM EPIPE EPROTO EPROTONOSUPPORT EPROTOTYPE ERANGE EROFS ESPIPE ESRCH ESTALE \
    ETIME ETIMEDOUT ETXTBSY EWOULDBLOCK EXDEV PRIORITY_LOW PRIORITY_BELOW_NORMAL \
    PRIORITY_NORMAL PRIORITY_ABOVE_NORMAL PRIORITY_HIGH PRIORITY_HIGHEST SIGHUP SIGINT \
    SIGQUIT SIGILL SIGTRAP SIGABRT SIGIOT SIGBUS SIGFPE SIGKILL SIGUSR1 SIGSEGV SIGUSR2 \
    SIGPIPE SIGALRM SIGTERM SIGCHLD SIGSTKFLT SIGCONT SIGSTOP SIGTSTP SIGTTIN SIGTTOU SIGURG \
    SIGXCPU SIGXFSZ SIGVTALRM SIGPROF SIGWINCH SIGIO SIGPOLL SIGPWR SIGSYS UV_FS_SYMLINK_DIR \
    UV_FS_SYMLINK_JUNCTION O_RDONLY O_WRONLY O_RDWR UV_DIRENT_UNKNOWN UV_DIRENT_FILE \
    UV_DIRENT_DIR UV_DIRENT_LINK UV_DIRENT_FIFO UV_DIRENT_SOCKET UV_DIRENT_CHAR \
    UV_DIRENT_BLOCK S_IFMT S_IFREG S_IFDIR S_IFCHR S_IFBLK S_IFIFO S_IFLNK S_IFSOCK O_CREAT \
    O_EXCL UV_FS_O_FILEMAP UV_FS_O_TEMPORARY UV_FS_O_SHORT_LIVED UV_FS_O_SEQUENTIAL \
    UV_FS_O_RANDOM O_NOCTTY O_TRUNC O_APPEND O_DIRECTORY O_NOATIME O_NOFOLLOW O_SYNC O_DSYNC \
    O_DIRECT O_NONBLOCK S_IRWXU S_IRUSR S_IWUSR S_IXUSR S_IRWXG S_IRGRP S_IWGRP S_IXGRP \
    S_IRWXO S_IROTH S_IWOTH S_IXOTH F_OK R_OK W_OK X_OK UV_FS_COPYFILE_EXCL COPYFILE_EXCL \
    UV_FS_COPYFILE_FICLONE COPYFILE_FICLONE UV_FS_COPYFILE_FICLONE_FORCE \
    COPYFILE_FICLONE_FORCE SSL_OP_ALL SSL_OP_ALLOW_NO_DHE_KEX \
    SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION SSL_OP_CIPHER_SERVER_PREFERENCE \
    SSL_OP_CISCO_ANYCONNECT SSL_OP_COOKIE_EXCHANGE SSL_OP_CRYPTOPRO_TLSEXT_BUG \
    SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS SSL_OP_LEGACY_SERVER_CONNECT SSL_OP_NO_COMPRESSION \
    SSL_OP_NO_ENCRYPT_THEN_MAC SSL_OP_NO_QUERY_MTU SSL_OP_NO_RENEGOTIATION \
    SSL_OP_NO_SESSION_RESUMPTION_ON_RENEGOTIATION SSL_OP_NO_SSLv2 SSL_OP_NO_SSLv3 \
    SSL_OP_NO_TICKET SSL_OP_NO_TLSv1 SSL_OP_NO_TLSv1_1 SSL_OP_NO_TLSv1_2 SSL_OP_NO_TLSv1_3 \
    SSL_OP_PRIORITIZE_CHACHA SSL_OP_TLS_ROLLBACK_BUG ENGINE_METHOD_RSA ENGINE_METHOD_DSA \
    ENGINE_METHOD_DH ENGINE_METHOD_RAND ENGINE_METHOD_EC ENGINE_METHOD_CIPHERS \
    ENGINE_METHOD_DIGESTS ENGINE_METHOD_PKEY_METHS ENGINE_METHOD_PKEY_ASN1_METHS \
    ENGINE_METHOD_ALL ENGINE_METHOD_NONE DH_CHECK_P_NOT_SAFE_PRIME DH_CHECK_P_NOT_PRIME \
    DH_UNABLE_TO_CHECK_GENERATOR DH_NOT_SUITABLE_GENERATOR RSA_PKCS1_PADDING \
    RSA_SSLV23_PADDING RSA_NO_PADDING RSA_PKCS1_OAEP_PADDING RSA_X931_PADDING \
    RSA_PKCS1_PSS_PADDING RSA_PSS_SALTLEN_DIGEST RSA_PSS_SALTLEN_MAX_SIGN \
    RSA_PSS_SALTLEN_AUTO TLS1_VERSION TLS1_1_VERSION TLS1_2_VERSION TLS1_3_VERSION \
    POINT_CONVERSION_COMPRESSED POINT_CONVERSION_UNCOMPRESSED POINT_CONVERSION_HYBRID \
";

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::super::{
        PureModule, module_source, parse_module_source, rewrite_commonjs_util_requires,
        rewrite_util_requires, tests::free_names,
    };
    use super::{CoreModule, DEPENDENCY_INTRINSIC, PLACEHOLDERS};
    use crate::ast::ParseGoal;
    use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

    /// No other ambient name: a program cannot give these sources a value by
    /// declaring a global, and they reach the host through no other operation.
    #[test]
    fn the_sources_read_only_their_globals_and_the_dependency_operation() {
        for module in CoreModule::ALL {
            let globals: BTreeSet<String> =
                module.globals().iter().map(|name| (*name).into()).collect();
            let has_dependencies = matches!(
                module,
                CoreModule::Constants
                    | CoreModule::Dns
                    | CoreModule::Http
                    | CoreModule::Module
                    | CoreModule::WorkerThreads
            );
            let mut expected = globals.clone();
            let mut protected = BTreeSet::from(["globalThis".to_string()]);
            if module != CoreModule::Constants {
                protected.insert("%NodeError".to_string());
            }
            if has_dependencies {
                expected.insert(PLACEHOLDERS[0].0.to_string());
                protected.insert(DEPENDENCY_INTRINSIC.to_string());
            }
            // `arguments` is a function's own.
            let own = |mut names: BTreeSet<String>| {
                names.remove("arguments");
                names
            };
            let core = PureModule::Core(module);
            let free = free_names(&mut parse_module_source(core).expect("parses"));
            assert_eq!(own(free), expected, "{module:?}");
            let free = free_names(&mut module_source(&globals, core).expect("builds"));
            assert_eq!(own(free), protected, "{module:?}");
        }
    }

    #[test]
    fn a_program_loads_them_at_run_time() {
        for name in [
            "constants",
            "dns",
            "dns/promises",
            "http",
            "http2",
            "module",
            "v8",
            "worker_threads",
        ] {
            let tree = CanonicalEs2020Parser
                .parse_with_options(
                    ParserSource {
                        label: "core-module.js".into(),
                        text: format!("const loaded = require('{name}');"),
                    },
                    ParseGoal::Script,
                    &ParserOptions::default(),
                )
                .expect("parses");
            assert!(rewrite_util_requires(&tree).unwrap().is_none(), "{name}");
            assert!(
                rewrite_commonjs_util_requires(&tree).unwrap().is_none(),
                "{name}"
            );
        }
    }
}
