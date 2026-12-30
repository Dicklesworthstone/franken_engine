//! `require('util')`, `require('node:util')` and `util/types` (bd-9vouw.109).
//!
//! Generic module loading needs file-system authority, so lowering refuses
//! a `require` read. util is a Node builtin with no authority: its members
//! format and inspect values, set up prototype chains, and wrap functions.
//! When a program has a `require('util')` whose `require` is the free
//! global, the rewrite puts
//!
//! ```text
//! const %util_module = <private synchronous loader>;
//! ```
//!
//! first in the program and replaces each such call with `%util_module()`
//! (`util/types` with `%util_module().types`). Successful first-use
//! initialization is cached; uncalled functions do not initialize modules.
//! No source text can spell a `%` name. UTIL_SOURCE is engine-owned
//! JavaScript. It reads standard globals by name; one the program declares
//! at its top level (`const { TextEncoder } = require('util')`) is read
//! through `globalThis` instead. `inspect`, `format` and the internal type
//! tag behind `types` are HostCalls on the console formatter and the
//! engine's own object model: builtin:UtilInspect, builtin:UtilFormat and
//! builtin:UtilTypeTag. MIME records share the metered Fetch parser and
//! serializer. Public parameter objects and iterators use the same live Map.
//! Omitted `parseArgs` arguments use private process-argument hostcalls:
//! reading them requires the embedder's explicit process-shape grant at
//! invocation, never at module initialization or when `args` is supplied.
//! `callbackify` settles its callbacks on the existing next-tick queue via
//! a private Builtin operation. It observes no clock and grants no timer
//! authority; ordinary process.nextTick keeps its separate Timer gate.
//!
//! A `require` the program declares in an enclosing scope (a parameter, a
//! local function) is its own and is called as written. The same pure-module
//! lowering hook also materializes `events` over the native EventEmitter
//! constructor and ordinary async listener registration (bd-305gi), and `vm`
//! (bd-9vouw.303):
//! Node's shape, whose every code-running entry point refuses with an
//! EvalError when called, so a package that loads `vm` for an optional
//! feature loads (jsonpath-plus). `stream` (bd-305gi.1) is engine-owned
//! JavaScript too: Node's Readable / Writable / Duplex / Transform /
//! PassThrough state machines, finished and pipeline, over the events
//! module's EventEmitter, string_decoder and the process.nextTick queue. It
//! serves every free CommonJS `require('stream')` / `require('node:stream')`,
//! so direct destructures, namespace bindings and deferred loads share the
//! same constructors, async iteration and lifecycle. Source-only ESM imports
//! use this same module through `esm_core_imports`; imports with an installed
//! resolver keep their authenticated runtime-module boundary. `buffer`
//! (bd-305gi.3) is Node's module object over the
//! realm's Buffer, atob, btoa and Blob, so `require('buffer').Buffer`,
//! safer-buffer's key copy and a destructured `{ Buffer }` load; the script
//! goal refused every such form as a file read. No filesystem/module-load
//! authority is introduced. `querystring` (bd-305gi) uses the native module
//! factory also used by dynamic CommonJS `require`, so literal, deferred and
//! dynamic requests share one realm-owned object and the same native methods.
//! `core_modules` holds the modules that only a runtime load reaches.
//! The filesystem facade shares these hooks through
//! `fs_module`; its methods retain their native fs:read/fs:write checks.
//! Other specifiers and `require` as a value keep their existing authority checks.

use std::collections::{BTreeMap, BTreeSet};

// Filesystem methods retain the caller's FsRead/FsWrite checks at invocation.
#[path = "core_modules.rs"]
mod core_modules;
#[cfg(test)]
#[path = "diagnostics_channel_module_tests.rs"]
mod diagnostics_channel_module_tests;
#[path = "fs_module.rs"]
mod fs_module;
#[path = "native_module_loader.rs"]
mod native_module_loader;
#[path = "process_module.rs"]
mod process_module;
#[cfg(test)]
#[path = "readline_module_tests.rs"]
mod readline_module_tests;
#[cfg(test)]
#[path = "stream_operators.rs"]
mod stream_operators;
#[path = "zlib_module.rs"]
mod zlib_module;

pub(crate) use core_modules::core_module_export_names;

use super::LoweringPipelineError;
use super::native_module_source::NativeModuleSource;
use super::with_statement::{
    FunctionBody, FunctionParts, Outcome, Search, Walk, lexical_names, var_names, walk_class,
    walk_expression, walk_function, walk_pattern, walk_statement, walk_switch_cases,
};
use crate::ast::ParseGoal;
use crate::ast::{
    AssignmentOperator, BindingPattern, CatchClause, Expression, MethodDefinition, SourceSpan,
    Statement, SwitchCase, SyntaxTree, VariableDeclaration, VariableDeclarationKind,
    VariableDeclarator,
};
use crate::baseline_interpreter::is_node_core_module_specifier;
use crate::js_string::JsString;
use crate::module_resolver::NativeBuiltinModule;
use crate::parser::{CanonicalEs2020Parser, ParserOptions, ParserSource};

/// `util.inspect(value, { depth })`: the console formatter at a depth.
pub(super) const UTIL_INSPECT_CAPABILITY: &str = "builtin:UtilInspect";
/// `util.format(...args)`: console.log's formatting of an argument list.
pub(super) const UTIL_FORMAT_CAPABILITY: &str = "builtin:UtilFormat";
/// The engine's internal type of a value, for `util.types`.
pub(super) const UTIL_TYPE_TAG_CAPABILITY: &str = "builtin:UtilTypeTag";

const INSPECT_INTRINSIC: &str = "%UtilInspect";
const FORMAT_INTRINSIC: &str = "%UtilFormat";
const TYPE_TAG_INTRINSIC: &str = "%UtilTypeTag";
const PROCESS_ARGV_INTRINSIC: &str = "%UtilProcessArgv";
const PROCESS_EXEC_ARGV_INTRINSIC: &str = "%UtilProcessExecArgv";
const CALLBACKIFY_NEXT_TICK_INTRINSIC: &str = "%UtilCallbackifyNextTick";

/// The program binding that caches the module object.
const MODULE_BINDING: &str = "%util_module";
const EVENTS_MODULE_BINDING: &str = "%events_module";
const ASSERT_MODULE_BINDING: &str = "%assert_module";
const TIMERS_MODULE_BINDING: &str = "%timers_module";
const STRING_DECODER_MODULE_BINDING: &str = "%string_decoder_module";
const READLINE_MODULE_BINDING: &str = "%readline_module";
const VM_MODULE_BINDING: &str = "%vm_module";
const TTY_MODULE_BINDING: &str = "%tty_module";
const PUNYCODE_MODULE_BINDING: &str = "%punycode_module";
const STREAM_MODULE_BINDING: &str = "%stream_module";
const STREAM_CONSUMERS_BINDING: &str = "%stream_consumers";
const WEB_STREAMS_BINDING: &str = "%web_streams";
const BUFFER_MODULE_BINDING: &str = "%buffer_module";
const QUERYSTRING_MODULE_BINDING: &str = "%querystring_module";
const DIAGNOSTICS_CHANNEL_BINDING: &str = "%diagnostics_channel_module";
const ASYNC_HOOKS_BINDING: &str = "%async_hooks_module";
const ASYNC_HOOKS_PLACEHOLDERS: [(&str, &str); 1] = [("__franken_async_frame", "%AsyncFrame")];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PureModule {
    Util,
    Events,
    Assert,
    Timers,
    StringDecoder,
    Readline,
    Vm,
    Tty,
    Punycode,
    Process,
    Buffer,
    Querystring,
    Zlib,
    DiagnosticsChannel,
    AsyncHooks,
    StreamConsumers,
    WebStreams,
    Core(core_modules::CoreModule),
    // After Events and StringDecoder: its declaration reads theirs.
    Stream,
}

impl PureModule {
    fn binding(self) -> &'static str {
        match self {
            Self::Util => MODULE_BINDING,
            Self::Events => EVENTS_MODULE_BINDING,
            Self::Assert => ASSERT_MODULE_BINDING,
            Self::Timers => TIMERS_MODULE_BINDING,
            Self::StringDecoder => STRING_DECODER_MODULE_BINDING,
            Self::Readline => READLINE_MODULE_BINDING,
            Self::Vm => VM_MODULE_BINDING,
            Self::Tty => TTY_MODULE_BINDING,
            Self::Punycode => PUNYCODE_MODULE_BINDING,
            Self::Process => process_module::BINDING,
            Self::Buffer => BUFFER_MODULE_BINDING,
            Self::Querystring => QUERYSTRING_MODULE_BINDING,
            Self::Zlib => zlib_module::BINDING,
            Self::DiagnosticsChannel => DIAGNOSTICS_CHANNEL_BINDING,
            Self::AsyncHooks => ASYNC_HOOKS_BINDING,
            Self::Stream => STREAM_MODULE_BINDING,
            Self::StreamConsumers => STREAM_CONSUMERS_BINDING,
            Self::WebStreams => WEB_STREAMS_BINDING,
            Self::Core(module) => module.binding(),
        }
    }
}

/// UTIL_SOURCE spells the intrinsics with these names, which the parser
/// accepts, and the rewrite renames them to their `%` forms.
const PLACEHOLDERS: [(&str, &str); 8] = [
    ("__franken_util_inspect", INSPECT_INTRINSIC),
    ("__franken_util_format", FORMAT_INTRINSIC),
    ("__franken_util_type_tag", TYPE_TAG_INTRINSIC),
    ("__franken_util_process_argv", PROCESS_ARGV_INTRINSIC),
    (
        "__franken_util_process_exec_argv",
        PROCESS_EXEC_ARGV_INTRINSIC,
    ),
    (
        "__franken_util_callbackify_next_tick",
        CALLBACKIFY_NEXT_TICK_INTRINSIC,
    ),
    ("__franken_util_timer_promise", "%UtilTimerPromise"),
    ("__franken_util_system_error", "%UtilSystemError"),
];

pub(super) fn intrinsic_capability(name: &str) -> Option<&'static str> {
    match name {
        INSPECT_INTRINSIC => Some(UTIL_INSPECT_CAPABILITY),
        FORMAT_INTRINSIC => Some(UTIL_FORMAT_CAPABILITY),
        TYPE_TAG_INTRINSIC => Some(UTIL_TYPE_TAG_CAPABILITY),
        PROCESS_ARGV_INTRINSIC => Some(crate::capability::UTIL_PROCESS_ARGV_CAPABILITY),
        PROCESS_EXEC_ARGV_INTRINSIC => Some(crate::capability::UTIL_PROCESS_EXEC_ARGV_CAPABILITY),
        CALLBACKIFY_NEXT_TICK_INTRINSIC => Some("builtin:UtilCallbackifyNextTick"),
        "%UtilTimerPromise" => Some("builtin:UtilTimerPromise"),
        "%UtilSystemError" => Some("builtin:UtilSystemError"),
        "%AssertCallExpression" => Some("builtin:AssertCallExpression"),
        "%AssertLineDiff" => Some("builtin:AssertLineDiff"),
        "%AsyncFrame" => Some("builtin:AsyncFrame"),
        "%EventsConstructorRef" => Some("builtin:EventEmitterConstructorRef"),
        "%EventsOnce" => Some("builtin:EventsOnce"),
        "%EventsAddAbortListener" => Some("builtin:EventsAddAbortListener"),
        "%EventsDeliverPreaborted" => Some("builtin:EventsDeliverPreaborted"),
        "%TimersPromisesSetTimeout" => Some("builtin:TimersPromisesSetTimeout"),
        "%TimersPromisesSetImmediate" => Some("builtin:TimersPromisesSetImmediate"),
        "%TimersPromisesSetInterval" => Some("builtin:TimersPromisesSetInterval"),
        "%StreamNextTick" => Some("builtin:ProcessNextTick"),
        "%StreamPreserveChunks" => Some("builtin:StreamPreserveChunks"),
        "%StreamDeferIdleEof" => Some("builtin:StreamDeferIdleEof"),
        "%NodeBuiltinMajor" => Some("builtin:NodeBuiltinMajor"),
        NODE_ERROR_INTRINSIC => Some("builtin:NodeError"),
        "%NodeMimeParse" => Some("builtin:NodeMimeParse"),
        "%NodeMimeParameterError" => Some("builtin:NodeMimeParameterError"),
        "%NodeMimeParametersString" => Some("builtin:NodeMimeParametersString"),
        "%StreamReadPrefix" => Some("builtin:StreamReadPrefix"),
        "%StreamTextTail" => Some("builtin:StringPrototypeSlice"),
        "%StreamPlainTextSlice" => Some("builtin:StreamPlainTextSlice"),
        "%QuerystringModule" => Some("builtin:QuerystringModule"),
        "%CoreNamespace" => Some("builtin:CoreNamespace"),
        "%CoreFacade" => Some("builtin:CoreFacade"),
        "%NativeEventsModule" => Some("builtin:NativeEventsModule"),
        "%NativeStringDecoderModule" => Some("builtin:NativeStringDecoderModule"),
        "%NativeBufferPlatform" => Some("builtin:OsPlatform"),
        "%NativeBufferConstructor" => Some("builtin:NativeBufferConstructor"),
        "%NativeBlobConstructor" => Some("builtin:NativeBlobConstructor"),
        "%NativeBinaryPrimordials" => Some("builtin:NativeBinaryPrimordials"),
        "%NativeBufferModule" => Some("builtin:NativeBufferModule"),
        "%BufferResolveObjectUrl" => Some("builtin:UrlResolveObjectUrl"),
        "%NativeStreamModule" => Some("builtin:NativeStreamModule"),
        "%NativeWebStreamsModule" => Some("builtin:NativeWebStreamsModule"),
        "%NativeZlibModule" => Some("builtin:NativeZlibModule"),
        _ => fs_module::intrinsic_capability(name)
            .or_else(|| zlib_module::intrinsic_capability(name))
            .or_else(|| process_module::intrinsic_capability(name))
            .or_else(|| core_modules::intrinsic_capability(name)),
    }
}

/// The module object, built once per program.
// Keep the executable source in one place for native lowering and differential tests.
const UTIL_SOURCE: &str = include_str!("util_module.js");
const EVENTS_SOURCE: &str = include_str!("events_module.js");
const ASSERT_SOURCE: &str = include_str!("assert_module.js");
const TIMERS_SOURCE: &str = include_str!("timers_module.js");
const STRING_DECODER_SOURCE: &str = include_str!("string_decoder_module.js");
const READLINE_SOURCE: &str = include_str!("readline_module.js");
const DIAGNOSTICS_CHANNEL_SOURCE: &str = include_str!("diagnostics_channel_module.js");
const ASYNC_HOOKS_SOURCE: &str = include_str!("async_hooks_module.js");
// Install collection operators on the same realm-owned constructor returned
// by the stream factory. Both files remain engine-owned source parsed by the
// native lowerer; no second module instance or additional host authority.
const STREAM_SOURCE: &str = concat!(
    "(",
    include_str!("stream_operators.js"),
    ")(",
    include_str!("stream_module.js"),
    ")",
);
const STREAM_CONSUMERS_SOURCE: &str = include_str!("stream_consumers.js");
// Text transforms reuse both the native codec objects and these exact stream
// constructors. The installer adds exports without creating another module.
const WEB_STREAMS_SOURCE: &str = concat!(
    "(",
    include_str!("blob_stream.js"),
    ")((",
    include_str!("web_text_stream_module.js"),
    ")(",
    include_str!("web_stream_module.js"),
    "))",
);
const WEB_STREAMS_PLACEHOLDERS: [(&str, &str); 1] = [(
    "__franken_web_binary_primordials",
    "%NativeBinaryPrimordials",
)];
// File owns only metadata; native Blob owns bytes and the shared byte-stream
// module owns demand, BYOB transfer and cancellation. Parsing is still eager.
const BUFFER_SOURCE: &str = concat!(
    "(",
    include_str!("form_data_module.js"),
    ")((",
    include_str!("buffer_file_module.js"),
    ")(",
    include_str!("buffer_module.js"),
    "))",
);
// The runtime provider keeps the intrinsic binary constructors even if a
// package replaces realm globals before its first require. File belongs to
// this retained factory; a guest global must not become its implementation.
const NATIVE_BUFFER_BINDINGS_SOURCE: &str = "(function (Buffer, Blob, File, __franken_buffer_primordials) { \
    return __franken_native_buffer_source; \
    })(__franken_native_buffer_constructor(), __franken_native_blob_constructor(), undefined, \
       __franken_native_binary_primordials())";
const BUFFER_PLACEHOLDERS: [(&str, &str); 1] = [(
    "__franken_buffer_resolve_object_url",
    "%BufferResolveObjectUrl",
)];
// The factory reads no guest globals and returns the realm's cached module.
// Its methods are native callable values, not wrappers with separate identities.
const QUERYSTRING_SOURCE: &str = "__franken_querystring_module()";

const QUERYSTRING_PLACEHOLDERS: [(&str, &str); 1] =
    [("__franken_querystring_module", "%QuerystringModule")];

const TIMERS_PLACEHOLDERS: [(&str, &str); 3] = [
    ("__franken_timers_timeout", "%TimersPromisesSetTimeout"),
    ("__franken_timers_immediate", "%TimersPromisesSetImmediate"),
    ("__franken_timers_interval", "%TimersPromisesSetInterval"),
];

/// `vm`: Node's members, but the engine has no vm contexts, so every entry
/// point that would run code refuses when called, as `eval` does without the
/// runtime.eval grant. Loading the module runs nothing, and that is all that
/// `jsdom` without scripts and `jsonpath-plus` need of it.
const VM_SOURCE: &str = r#"(function () {
  'use strict';
  function refuse() {
    throw new EvalError('code generation from strings is not permitted: the vm module has no contexts in this engine');
  }
  function received(value) {
    if (value === null || value === undefined) return `Received ${value}`;
    if (typeof value === 'function') return `Received function ${value.name}`;
    let shown = typeof value === 'bigint' ? `${value}n` : String(value);
    if (shown.length > 28) shown = `${shown.slice(0, 25)}...`;
    return `Received type ${typeof value} (${typeof value === 'string' ? `'${shown}'` : shown})`;
  }
  class Script {
    constructor(code, options = {}) { refuse(); }
    runInThisContext(options) { refuse(); }
    runInContext(contextifiedObject, options) { refuse(); }
    runInNewContext(contextObject, options) { refuse(); }
  }
  return {
    Script,
    createContext(contextObject = {}, options = {}) { refuse(); },
    createScript(code, options) { refuse(); },
    runInContext(code, contextifiedObject, options) { refuse(); },
    runInNewContext(code, contextObject, options) { refuse(); },
    runInThisContext(code, options) { refuse(); },
    isContext(object) {
      if (object === null || typeof object !== 'object') {
        const error = new TypeError(`The "object" argument must be of type object. ${received(object)}`);
        error.code = 'ERR_INVALID_ARG_TYPE';
        throw error;
      }
      return false;
    },
    compileFunction(code, params, options = {}) { refuse(); },
    measureMemory(options = {}) {
      const error = new TypeError('The feature vm.measureMemory is unavailable in this engine');
      error.code = 'ERR_FEATURE_UNAVAILABLE_ON_PLATFORM';
      throw error;
    },
    constants: Object.freeze(Object.assign(Object.create(null), {
      USE_MAIN_CONTEXT_DEFAULT_LOADER: Symbol('vm_dynamic_import_main_context_default'),
      DONT_CONTEXTIFY: Symbol('vm_context_no_contextify')
    }))
  };
})()"#;

/// `tty` (bd-9vouw.538): the engine captures a program's output, so no file
/// descriptor is ever a terminal. `debug` and supports-color ask at load.
/// Opening one as a terminal fails with Node's error for a plain file.
const TTY_SOURCE: &str = r#"(function () {
  'use strict';
  function isatty(fd) { return false; }
  function refuse(fd) {
    var error;
    if (fd >> 0 !== fd || fd < 0) {
      error = new RangeError('"fd" must be a positive integer: ' + String(fd));
      error.code = 'ERR_INVALID_FD';
      throw error;
    }
    error = new Error('TTY initialization failed: uv_tty_init returned EINVAL (invalid argument)');
    error.name = 'SystemError';
    error.code = 'ERR_TTY_INIT_FAILED';
    error.errno = -22;
    error.syscall = 'uv_tty_init';
    throw error;
  }
  function ReadStream(fd) { refuse(fd); }
  function WriteStream(fd) { refuse(fd); }
  WriteStream.prototype.isTTY = true;
  return { isatty: isatty, ReadStream: ReadStream, WriteStream: WriteStream };
})()"#;

/// `punycode` (bd-9vouw.538), which markdown-it and tough-cookie load.
const PUNYCODE_SOURCE: &str = include_str!("punycode_module.js");

// A private dependency, not an ambient HostCall or a public util property, and
// what its messages need from the engine (baseline_interpreter/assert_text.rs).
const ASSERT_PLACEHOLDERS: [(&str, &str); 3] = [
    ("__franken_assert_util", MODULE_BINDING),
    ("__franken_assert_call_expression", "%AssertCallExpression"),
    ("__franken_assert_line_diff", "%AssertLineDiff"),
];

const EVENTS_PLACEHOLDERS: [(&str, &str); 3] = [
    ("__franken_events_constructor", "%EventsConstructorRef"),
    (
        "__franken_events_add_abort_listener",
        "%EventsAddAbortListener",
    ),
    (
        "__franken_events_deliver_preaborted",
        "%EventsDeliverPreaborted",
    ),
];

// The events and string_decoder modules the stream module builds on (each
// declared before it), and the process.nextTick queue.
const STREAM_PLACEHOLDERS: [(&str, &str); 8] = [
    ("__franken_stream_events", EVENTS_MODULE_BINDING),
    (
        "__franken_stream_string_decoder",
        STRING_DECODER_MODULE_BINDING,
    ),
    ("__franken_stream_next_tick", "%StreamNextTick"),
    ("__franken_stream_preserve_chunks", "%StreamPreserveChunks"),
    ("__franken_stream_defer_idle_eof", "%StreamDeferIdleEof"),
    ("__franken_stream_read_prefix", "%StreamReadPrefix"),
    ("__franken_stream_text_tail", "%StreamTextTail"),
    ("__franken_stream_plain_text_slice", "%StreamPlainTextSlice"),
];

// These are canonical private dependencies, not ambient require or host I/O.
const PROFILE_PLACEHOLDERS: [(&str, &str); 1] = [("__franken_node_major", "%NodeBuiltinMajor")];

const MIME_PLACEHOLDERS: [(&str, &str); 3] = [
    ("__franken_mime_parse", "%NodeMimeParse"),
    ("__franken_mime_parameter_error", "%NodeMimeParameterError"),
    (
        "__franken_mime_parameters_string",
        "%NodeMimeParametersString",
    ),
];

const READLINE_PLACEHOLDERS: [(&str, &str); 2] = [
    ("__franken_readline_events", EVENTS_MODULE_BINDING),
    ("__franken_readline_decoder", STRING_DECODER_MODULE_BINDING),
];

/// Recognize a literal pure-builtin request before resolving the `require`
/// binding. The optional member selects util's `types` submodule.
fn builtin_require_member(expression: &Expression) -> Option<(PureModule, Option<&'static str>)> {
    let Expression::Call {
        callee, arguments, ..
    } = expression
    else {
        return None;
    };
    if !matches!(callee.as_ref(), Expression::Identifier(name) if name == "require") {
        return None;
    };
    let [Expression::StringLiteral(specifier)] = arguments.as_slice() else {
        return None;
    };
    if ["util", "node:util", "sys", "node:sys"]
        .iter()
        .any(|name| *specifier == *name)
    {
        Some((PureModule::Util, None))
    } else if *specifier == "util/types" || *specifier == "node:util/types" {
        Some((PureModule::Util, Some("types")))
    } else if *specifier == "events" || *specifier == "node:events" {
        Some((PureModule::Events, None))
    } else if *specifier == "assert" || *specifier == "node:assert" {
        Some((PureModule::Assert, None))
    } else if *specifier == "assert/strict" || *specifier == "node:assert/strict" {
        Some((PureModule::Assert, Some("strict")))
    } else if *specifier == "timers" || *specifier == "node:timers" {
        Some((PureModule::Timers, None))
    } else if *specifier == "timers/promises" || *specifier == "node:timers/promises" {
        Some((PureModule::Timers, Some("promises")))
    } else if *specifier == "string_decoder" || *specifier == "node:string_decoder" {
        Some((PureModule::StringDecoder, None))
    } else if *specifier == "readline" || *specifier == "node:readline" {
        Some((PureModule::Readline, None))
    } else if *specifier == "readline/promises" || *specifier == "node:readline/promises" {
        Some((PureModule::Readline, Some("promises")))
    } else if *specifier == "vm" || *specifier == "node:vm" {
        Some((PureModule::Vm, None))
    } else if *specifier == "tty" || *specifier == "node:tty" {
        Some((PureModule::Tty, None))
    } else if *specifier == "punycode" || *specifier == "node:punycode" {
        Some((PureModule::Punycode, None))
    } else if *specifier == "process" || *specifier == "node:process" {
        Some((PureModule::Process, None))
    } else if *specifier == "buffer" || *specifier == "node:buffer" {
        Some((PureModule::Buffer, None))
    } else if *specifier == "querystring" || *specifier == "node:querystring" {
        Some((PureModule::Querystring, None))
    } else if *specifier == "zlib" || *specifier == "node:zlib" {
        Some((PureModule::Zlib, None))
    } else if *specifier == "diagnostics_channel" || *specifier == "node:diagnostics_channel" {
        Some((PureModule::DiagnosticsChannel, None))
    } else if *specifier == "async_hooks" || *specifier == "node:async_hooks" {
        Some((PureModule::AsyncHooks, None))
    } else if *specifier == "stream" || *specifier == "node:stream" {
        Some((PureModule::Stream, None))
    } else if *specifier == "stream/consumers" || *specifier == "node:stream/consumers" {
        Some((PureModule::StreamConsumers, None))
    } else if *specifier == "stream/web" || *specifier == "node:stream/web" {
        Some((PureModule::WebStreams, None))
    } else if *specifier == "stream/promises" || *specifier == "node:stream/promises" {
        Some((PureModule::Stream, Some("promises")))
    } else {
        let native = NativeBuiltinModule::from_specifier(specifier.as_str()?)?;
        let (module, member) = core_modules::CoreModule::of(native)?;
        Some((PureModule::Core(module), member))
    }
}

fn is_builtin_require_call(expression: &Expression) -> bool {
    builtin_require_member(expression).is_some()
}

const BUILTIN_REQUIRE_SEARCH: Search = Search {
    statement: |_| false,
    expression: is_builtin_require_call,
};

/// The standard globals UTIL_SOURCE reads by name. A program that declares
/// one at its top level would capture the module's reference, so the
/// module reads those through `globalThis` instead.
const MODULE_GLOBALS: [&str; 19] = [
    "Array",
    "Buffer",
    "Date",
    "Error",
    "Float16Array",
    "Function",
    "JSON",
    "Map",
    "Object",
    "Promise",
    "Reflect",
    "RegExp",
    "Set",
    "String",
    "Symbol",
    "TextDecoder",
    "TextEncoder",
    "TypeError",
    "Uint8Array",
];

const TIMERS_GLOBALS: [&str; 9] = [
    "Object",
    "Symbol",
    "TypeError",
    "setTimeout",
    "clearTimeout",
    "setImmediate",
    "clearImmediate",
    "setInterval",
    "clearInterval",
];

const STRING_DECODER_GLOBALS: [&str; 9] = [
    "ArrayBuffer",
    "Buffer",
    "DataView",
    "Object",
    "Reflect",
    "String",
    "TypeError",
    "Uint8Array",
    "WeakMap",
];

const EVENTS_GLOBALS: [&str; 14] = [
    "AbortController",
    "AbortSignal",
    "Array",
    "Error",
    "EventTarget",
    "Object",
    "Promise",
    "RangeError",
    "Reflect",
    "String",
    "Symbol",
    "TypeError",
    "WeakMap",
    "queueMicrotask",
];

const ASSERT_GLOBALS: [&str; 13] = [
    "Array",
    "Date",
    "Error",
    "JSON",
    "Map",
    "Object",
    "Reflect",
    "RegExp",
    "Set",
    "String",
    "Symbol",
    "TypeError",
    "Uint8Array",
];

const READLINE_GLOBALS: [&str; 11] = [
    "AbortController",
    "AbortSignal",
    "Date",
    "Error",
    "Object",
    "Promise",
    "Reflect",
    "String",
    "Symbol",
    "TypeError",
    "WeakMap",
];

const ASYNC_HOOKS_GLOBALS: [&str; 9] = [
    "Array",
    "Number",
    "Object",
    "RangeError",
    "Reflect",
    "String",
    "Symbol",
    "TypeError",
    "WeakMap",
];

const DIAGNOSTICS_CHANNEL_GLOBALS: [&str; 7] = [
    "Array",
    "Map",
    "Object",
    "Reflect",
    "TypeError",
    "WeakMap",
    "queueMicrotask",
];

const VM_GLOBALS: [&str; 5] = ["EvalError", "Object", "String", "Symbol", "TypeError"];
const TTY_GLOBALS: [&str; 3] = ["Error", "RangeError", "String"];
const PUNYCODE_GLOBALS: [&str; 3] = ["Math", "RangeError", "String"];

const BUFFER_GLOBALS: [&str; 5] = ["Blob", "Buffer", "File", "TextDecoder", "process"];

const STREAM_CONSUMERS_GLOBALS: [&str; 9] = [
    "Array",
    "Blob",
    "Buffer",
    "JSON",
    "Object",
    "Reflect",
    "Symbol",
    "TextDecoder",
    "Uint8Array",
];

const WEB_STREAMS_GLOBALS: [&str; 27] = [
    "AbortController",
    "AbortSignal",
    "ArrayBuffer",
    "BigInt64Array",
    "BigUint64Array",
    "DataView",
    "EventTarget",
    "Float16Array",
    "Float32Array",
    "Float64Array",
    "Int8Array",
    "Int16Array",
    "Int32Array",
    "Object",
    "Promise",
    "RangeError",
    "Reflect",
    "String",
    "Symbol",
    "TextDecoder",
    "TextEncoder",
    "TypeError",
    "Uint8Array",
    "Uint8ClampedArray",
    "Uint16Array",
    "Uint32Array",
    "WeakMap",
];

const STREAM_GLOBALS: [&str; 22] = [
    "AbortController",
    "AbortSignal",
    "AggregateError",
    "Array",
    "ArrayBuffer",
    "Buffer",
    "DataView",
    "Error",
    "EventTarget",
    "Function",
    "Math",
    "Number",
    "Object",
    "Promise",
    "RangeError",
    "Reflect",
    "Set",
    "String",
    "Symbol",
    "TypeError",
    "Uint8Array",
    "WeakMap",
];

/// Exact reserved names introduced by the engine-owned module rewriters.
pub(super) fn is_module_binding(name: &str) -> bool {
    matches!(
        name,
        MODULE_BINDING
            | EVENTS_MODULE_BINDING
            | ASSERT_MODULE_BINDING
            | TIMERS_MODULE_BINDING
            | STRING_DECODER_MODULE_BINDING
            | VM_MODULE_BINDING
            | TTY_MODULE_BINDING
            | PUNYCODE_MODULE_BINDING
            | READLINE_MODULE_BINDING
            | DIAGNOSTICS_CHANNEL_BINDING
            | STREAM_MODULE_BINDING
            | STREAM_CONSUMERS_BINDING
            | WEB_STREAMS_BINDING
            | BUFFER_MODULE_BINDING
            | QUERYSTRING_MODULE_BINDING
            | fs_module::MODULE_BINDING
            | process_module::BINDING
            | zlib_module::BINDING
    ) || core_modules::is_binding(name)
}

/// `const %util_module = <module>;`, which the rewrite puts first in the
/// program. Its initializer runs only engine-owned code.
pub(super) fn is_module_declaration(statement: &Statement) -> bool {
    if fs_module::is_module_declaration(statement) {
        return true;
    }
    matches!(
        statement,
        Statement::VariableDeclaration(declaration)
            if matches!(
                declaration.declarations.as_slice(),
                [VariableDeclarator {
                    pattern: BindingPattern::Identifier(name),
                    ..
                }] if is_module_binding(name)
            )
    )
}

pub(crate) fn has_ambient_fs_require(tree: &SyntaxTree) -> Result<bool, LoweringPipelineError> {
    fs_module::has_ambient_fs_require(tree)
}

pub(super) fn mutates_global_require(tree: &SyntaxTree) -> bool {
    fs_module::mutates_global_require(tree)
}

/// A module that code loads with `import()`: the name if it is a literal, and
/// where.
pub(crate) type ModuleLoad = (Option<JsString>, Option<SourceSpan>);

/// The `import()` calls in `tree`, for static analysis.
///
/// In a CommonJS module, a free `require` of a file or package by its literal
/// name also becomes an `import()` of it. Both load a module that is analyzed
/// on its own and take no other authority. `require.main` becomes the `module`
/// it may be. A `require` of a core module, or of a computed name, stays for
/// lowering to judge.
pub(crate) fn module_loads(
    tree: &mut SyntaxTree,
    commonjs: bool,
) -> Result<Vec<ModuleLoad>, LoweringPipelineError> {
    const LOADS: Search = Search {
        statement: |_| false,
        expression: |expression| {
            matches!(expression, Expression::Identifier(name)
                if name == "import" || name == "require")
        },
    };
    if !tree.body.iter().any(|node| LOADS.in_statement(node)) {
        return Ok(Vec::new());
    }
    let mut root = BTreeSet::new();
    var_names(&tree.body, &mut root);
    lexical_names(&tree.body, &mut root);
    if !commonjs || fs_module::mutates_global_require(tree) {
        root.insert("require".to_string());
    }
    let mut walker = ModuleLoads {
        scopes: vec![root],
        loads: Vec::new(),
    };
    for statement in &mut tree.body {
        walker.statement(statement)?;
    }
    Ok(walker.loads)
}

struct ModuleLoads {
    /// Names declared in each enclosing scope, innermost last.
    scopes: Vec<BTreeSet<String>>,
    loads: Vec<ModuleLoad>,
}

impl ModuleLoads {
    fn scoped(
        &mut self,
        names: BTreeSet<String>,
        walk: impl FnOnce(&mut Self) -> Outcome,
    ) -> Outcome {
        self.scopes.push(names);
        let outcome = walk(self);
        self.scopes.pop();
        outcome
    }

    fn declares(&self, name: &str) -> bool {
        self.scopes.iter().any(|scope| scope.contains(name))
    }

    fn is_free_require(&self, expression: &Expression) -> bool {
        matches!(expression, Expression::Identifier(name) if name == "require")
            && !self.declares("require")
    }
}

impl Walk for ModuleLoads {
    scoped_walk!();

    fn statement(&mut self, statement: &mut Statement) -> Outcome {
        let mut names = BTreeSet::new();
        loop_head_names(statement, &mut names);
        // A dynamic object environment can supply its own `require`.
        if matches!(statement, Statement::With(_)) {
            names.insert("require".to_string());
        }
        self.scoped(names, |walker| walk_statement(walker, statement))
    }

    fn class(
        &mut self,
        name: Option<&str>,
        super_class: Option<&mut Expression>,
        body: &mut [MethodDefinition],
    ) -> Outcome {
        let names = name.map(str::to_string).into_iter().collect();
        self.scoped(names, |walker| walk_class(walker, super_class, body))
    }

    fn expression(&mut self, expression: &mut Expression) -> Outcome {
        let is_main = matches!(expression, Expression::Member {
            object,
            property,
            computed: false,
            ..
        } if self.is_free_require(object)
            && !self.declares("module")
            && matches!(property.as_ref(), Expression::Identifier(name) if name == "main"));
        if is_main {
            *expression = Expression::Identifier("module".to_string());
            return Ok(());
        }
        if let Expression::Call {
            callee,
            arguments,
            span,
            ..
        } = expression
        {
            let name = match arguments.as_slice() {
                [Expression::StringLiteral(name)] => Some(name),
                _ => None,
            };
            if matches!(callee.as_ref(), Expression::Identifier(callee) if callee == "import") {
                self.loads.push((name.cloned(), *span));
            } else if self.is_free_require(callee)
                && name
                    .and_then(JsString::as_str)
                    .is_some_and(|name| !is_node_core_module_specifier(name))
            {
                **callee = Expression::Identifier("import".to_string());
            }
        }
        walk_expression(self, expression)
    }
}

/// Install private first-use loaders through the existing lowering hook.
/// Filesystem and pure modules, including private dependencies, share one
/// final AST pass. Direct-call facades and shadowed/nonliteral requires keep
/// their existing paths. Parsing and lowering are not deferred.
pub(super) fn rewrite_util_requires(
    tree: &SyntaxTree,
) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    let Some(mut rewritten) = rewrite_module_objects(tree)? else {
        return Ok(None);
    };
    native_module_loader::defer_modules(&mut rewritten)?;
    Ok(Some(rewritten))
}

/// Standalone IR0->IR1 lowering (`lower_ir0_to_ir1` / `lower_ir0_to_ir1_with_ambient_grant`)
/// runs without IR2/IR3 capability verification or `authority_footprint`'s
/// `has_ambient_fs_require` pre-check. Keep direct call-only fs HostCall
/// rewrites, while leaving bare/first-class `require('fs')` / `require('fs/promises')`
/// module loads untouched so the IR1 ambient-authority gate rejects them.
pub(super) fn rewrite_util_requires_without_fs_module_object(
    tree: &SyntaxTree,
) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    let Some(mut rewritten) = rewrite_module_objects_with_options(tree, false, false, false)?
    else {
        return Ok(None);
    };
    native_module_loader::defer_modules(&mut rewritten)?;
    Ok(Some(rewritten))
}

/// Authenticated CommonJS already owns a real runtime require. Preserve its
/// supported native source-module loads so literal, aliased and cross-module
/// calls share mutable objects. Script-only facades retain their rewrite.
pub(super) fn rewrite_commonjs_util_requires(
    tree: &SyntaxTree,
) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    let Some(mut rewritten) = rewrite_module_objects_with_runtime_sources(tree, false, true)?
    else {
        return Ok(None);
    };
    native_module_loader::defer_modules(&mut rewritten)?;
    Ok(Some(rewritten))
}

/// Fixed engine-owned entrypoints for the authenticated runtime provider.
/// Reuse the ordinary factory, dependency and first-use loader transforms;
/// captured guest source never enters this function. Submodules select a
/// property of the same retained parent module in the interpreter.
fn native_runtime_wrapper(native: NativeBuiltinModule) -> Option<(&'static str, usize)> {
    let loader_bytes = include_str!("native_module_loader.js").len();
    let util_bytes = UTIL_SOURCE.len() + include_str!("util_mime.js").len() + loader_bytes;
    match native {
        NativeBuiltinModule::Events => Some((
            "module.exports = require('events');",
            EVENTS_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Fs | NativeBuiltinModule::FsPromises => Some((
            "module.exports = require('fs');",
            // Admit the full temporary syntax before replacing the Stream,
            // EventEmitter and decoder factories with canonical providers.
            // Readline and Web Streams remain lazy private dependencies.
            fs_module::SOURCE_BYTES
                + STREAM_SOURCE.len()
                + EVENTS_SOURCE.len()
                + STRING_DECODER_SOURCE.len()
                + WEB_STREAMS_SOURCE.len()
                + READLINE_SOURCE.len()
                + include_str!("readline_cursor.js").len()
                + native_module_loader::stream_bridge_source_bytes()
                + loader_bytes * 6,
        )),
        NativeBuiltinModule::Buffer => Some((
            "module.exports = require('buffer');",
            // Blob methods admit Web Streams separately on first use.
            BUFFER_SOURCE.len() + NATIVE_BUFFER_BINDINGS_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Util | NativeBuiltinModule::UtilTypes => {
            Some(("module.exports = require('util');", util_bytes))
        }
        NativeBuiltinModule::Assert | NativeBuiltinModule::AssertStrict => Some((
            "module.exports = require('assert');",
            ASSERT_SOURCE.len() + loader_bytes + util_bytes,
        )),
        NativeBuiltinModule::StringDecoder => Some((
            "module.exports = require('string_decoder');",
            STRING_DECODER_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::TimersPromises => Some((
            "module.exports = require('timers/promises');",
            TIMERS_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::StreamConsumers => Some((
            "module.exports = require('stream/consumers');",
            STREAM_CONSUMERS_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::StreamWeb => Some((
            "module.exports = require('stream/web');",
            WEB_STREAMS_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Stream | NativeBuiltinModule::StreamPromises => Some((
            concat!(
                "module.exports = require('stream');",
                include_str!("crypto_streams.js"),
            ),
            // The ordinary module-object rewrite also installs collection
            // operators, Node/Web adapters and completion observation. Their
            // Web dependency is lazy at execution, but its syntax is still
            // parsed/lowered. Include all four private loaders and every
            // embedded source before admitting this retained factory.
            STREAM_SOURCE.len()
                + include_str!("crypto_streams.js").len()
                + EVENTS_SOURCE.len()
                + STRING_DECODER_SOURCE.len()
                + WEB_STREAMS_SOURCE.len()
                + native_module_loader::stream_bridge_source_bytes()
                + loader_bytes * 4,
        )),
        NativeBuiltinModule::Readline | NativeBuiltinModule::ReadlinePromises => Some((
            "module.exports = require('readline');",
            // Charge the complete temporary composition before replacing its
            // private dependencies with the realm's Events and decoder objects.
            READLINE_SOURCE.len()
                + include_str!("readline_cursor.js").len()
                + EVENTS_SOURCE.len()
                + STRING_DECODER_SOURCE.len()
                + loader_bytes * 3,
        )),
        NativeBuiltinModule::DiagnosticsChannel => Some((
            "module.exports = require('diagnostics_channel');",
            DIAGNOSTICS_CHANNEL_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::AsyncHooks => Some((
            "module.exports = require('async_hooks');",
            ASYNC_HOOKS_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Tty => Some((
            "module.exports = require('tty');",
            TTY_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Vm => Some((
            "module.exports = require('vm');",
            VM_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Punycode => Some((
            "module.exports = require('punycode');",
            PUNYCODE_SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Zlib => Some((
            "module.exports = require('zlib');",
            zlib_module::SOURCE.len() + loader_bytes,
        )),
        NativeBuiltinModule::Process => Some((
            "module.exports = require('process');",
            process_module::SOURCE.len() + loader_bytes,
        )),
        native => core_modules::CoreModule::of(native)
            .map(|(module, _)| (module.wrapper(), module.source().len() + loader_bytes)),
    }
}

/// Charge the complete embedded implementation before materializing its AST.
pub(crate) fn native_runtime_module_source_bytes(native: NativeBuiltinModule) -> Option<usize> {
    native_runtime_wrapper(native).map(|(wrapper, source_bytes)| wrapper.len() + source_bytes)
}

/// The immutable native sources are hashed by the engine build. The loader
/// still authenticates the runtime context, executable and persisted payload.
pub(crate) fn native_facade_sources_digest() -> crate::hash_tiers::ContentHash {
    crate::hash_tiers::ContentHash::from_bytes(*include_bytes!(concat!(
        env!("OUT_DIR"),
        "/native-facades.sha256"
    )))
}

#[test]
fn native_facade_sources_digest_matches_embedded_v1_cache_identity() {
    // Independent of the build script's directory walk. Reassemble the
    // original v1 frame from the actual embedded bytes in canonical order.
    let mut buf = Vec::new();
    {
        const EMBEDDED_SOURCES: &[(&str, &str)] = &[
            ("assert_module.js", include_str!("assert_module.js")),
            (
                "async_hooks_module.js",
                include_str!("async_hooks_module.js"),
            ),
            ("blob_stream.js", include_str!("blob_stream.js")),
            (
                "buffer_file_module.js",
                include_str!("buffer_file_module.js"),
            ),
            ("buffer_module.js", include_str!("buffer_module.js")),
            ("constants_module.js", include_str!("constants_module.js")),
            ("crypto_streams.js", include_str!("crypto_streams.js")),
            (
                "diagnostics_channel_module.js",
                include_str!("diagnostics_channel_module.js"),
            ),
            ("dns_module.js", include_str!("dns_module.js")),
            ("events_module.js", include_str!("events_module.js")),
            ("form_data_module.js", include_str!("form_data_module.js")),
            ("fs_callbacks.js", include_str!("fs_callbacks.js")),
            ("fs_copy.js", include_str!("fs_copy.js")),
            ("fs_directory.js", include_str!("fs_directory.js")),
            ("fs_module.js", include_str!("fs_module.js")),
            (
                "fs_recursive_readdir.js",
                include_str!("fs_recursive_readdir.js"),
            ),
            ("http2_module.js", include_str!("http2_module.js")),
            ("http_module.js", include_str!("http_module.js")),
            ("module_module.js", include_str!("module_module.js")),
            (
                "native_module_loader.js",
                include_str!("native_module_loader.js"),
            ),
            ("path_module.js", include_str!("path_module.js")),
            ("process_module.js", include_str!("process_module.js")),
            ("punycode_module.js", include_str!("punycode_module.js")),
            ("readline_cursor.js", include_str!("readline_cursor.js")),
            ("readline_module.js", include_str!("readline_module.js")),
            ("stream_consumers.js", include_str!("stream_consumers.js")),
            ("stream_finished.js", include_str!("stream_finished.js")),
            ("stream_module.js", include_str!("stream_module.js")),
            ("stream_operators.js", include_str!("stream_operators.js")),
            ("stream_web_bridge.js", include_str!("stream_web_bridge.js")),
            (
                "string_decoder_module.js",
                include_str!("string_decoder_module.js"),
            ),
            ("timers_module.js", include_str!("timers_module.js")),
            ("util_mime.js", include_str!("util_mime.js")),
            ("util_module.js", include_str!("util_module.js")),
            ("v8_module.js", include_str!("v8_module.js")),
            ("web_stream_module.js", include_str!("web_stream_module.js")),
            (
                "web_text_stream_module.js",
                include_str!("web_text_stream_module.js"),
            ),
            (
                "worker_threads_module.js",
                include_str!("worker_threads_module.js"),
            ),
            ("zlib_module.js", include_str!("zlib_module.js")),
        ];
        buf.extend_from_slice(b"franken-engine.native-facade-sources.v1");
        for (name, src) in EMBEDDED_SOURCES {
            buf.extend_from_slice(&(name.len() as u64).to_le_bytes());
            buf.extend_from_slice(name.as_bytes());
            buf.extend_from_slice(&(src.len() as u64).to_le_bytes());
            buf.extend_from_slice(src.as_bytes());
        }
    }
    let embedded = native_facade_sources_digest();
    assert_eq!(embedded, crate::hash_tiers::ContentHash::compute(&buf));
    *buf.last_mut().expect("nonempty facade frame") ^= 1;
    assert_ne!(embedded, crate::hash_tiers::ContentHash::compute(&buf));
}

pub(crate) fn native_runtime_module_tree(
    native: NativeBuiltinModule,
) -> Result<SyntaxTree, LoweringPipelineError> {
    let invalid = || LoweringPipelineError::InvariantViolation {
        detail: "the engine's native builtin module wrapper is invalid",
    };
    let (wrapper, _) = native_runtime_wrapper(native).ok_or_else(invalid)?;
    let tree = CanonicalEs2020Parser
        .parse_with_options(
            ParserSource {
                label: native.canonical_specifier().into(),
                text: wrapper.into(),
            },
            ParseGoal::Script,
            &ParserOptions::default(),
        )
        .map_err(|_| invalid())?;
    // Pre-substitute canonical native dependencies before materializing
    // module ASTs so cold starts never lex, parse, or clone hundreds of KB
    // of Stream/WebStreams/Events/StringDecoder syntax only to discard them
    // immediately below (`RC-1210-5B`).
    let native_substitutions: &[(PureModule, &'static str)] = match native {
        NativeBuiltinModule::Fs | NativeBuiltinModule::FsPromises => &[
            (PureModule::Events, "%NativeEventsModule"),
            (PureModule::StringDecoder, "%NativeStringDecoderModule"),
            (PureModule::Stream, "%NativeStreamModule"),
            (PureModule::WebStreams, "%NativeWebStreamsModule"),
        ],
        NativeBuiltinModule::Stream | NativeBuiltinModule::StreamPromises => &[
            (PureModule::Events, "%NativeEventsModule"),
            (PureModule::StringDecoder, "%NativeStringDecoderModule"),
            (PureModule::WebStreams, "%NativeWebStreamsModule"),
        ],
        NativeBuiltinModule::Readline | NativeBuiltinModule::ReadlinePromises => &[
            (PureModule::Events, "%NativeEventsModule"),
            (PureModule::StringDecoder, "%NativeStringDecoderModule"),
        ],
        _ => &[],
    };
    let mut rewritten =
        rewrite_module_objects_with_substitutions(&tree, true, false, true, native_substitutions)?
            .ok_or_else(invalid)?;
    if matches!(
        native,
        NativeBuiltinModule::Stream
            | NativeBuiltinModule::StreamPromises
            | NativeBuiltinModule::Fs
            | NativeBuiltinModule::FsPromises
            | NativeBuiltinModule::Readline
            | NativeBuiltinModule::ReadlinePromises
    ) {
        // The runtime provider shares its dependencies with public native
        // imports. Re-running the legacy Events initializer would reset
        // package-visible settings and methods; a private decoder factory
        // would create a different constructor and incompatible hidden state.
        // Restrict the substitution to this fixed engine-owned wrapper.
        for (binding, intrinsic) in [
            (EVENTS_MODULE_BINDING, "%NativeEventsModule"),
            (STRING_DECODER_MODULE_BINDING, "%NativeStringDecoderModule"),
        ] {
            let mut replaced = false;
            for statement in &mut rewritten.body {
                let Statement::VariableDeclaration(declaration) = statement else {
                    continue;
                };
                for declarator in &mut declaration.declarations {
                    if !matches!(&declarator.pattern, BindingPattern::Identifier(name) if name == binding)
                    {
                        continue;
                    }
                    if replaced
                        || declaration.kind != VariableDeclarationKind::Const
                        || declarator.initializer.is_none()
                    {
                        return Err(invalid());
                    }
                    declarator.initializer = Some(Expression::Call {
                        callee: Box::new(Expression::Identifier(intrinsic.into())),
                        arguments: Vec::new(),
                        span: Some(declarator.span),
                        diagnostic_site: Default::default(),
                    });
                    replaced = true;
                }
            }
            if !replaced {
                return Err(invalid());
            }
        }
    }
    if matches!(
        native,
        NativeBuiltinModule::Fs | NativeBuiltinModule::FsPromises
    ) {
        // A filesystem stream must inherit the realm's public Stream classes.
        // Remove only this exact private declaration, then replace its value
        // references with the native provider call. Keeping a declaration
        // would make the final composition pass install the Web bridge twice
        // and overwrite guest-visible Stream methods on an already loaded
        // shared object.
        let mut removed = 0;
        rewritten.body.retain(|statement| {
            let Statement::VariableDeclaration(declaration) = statement else {
                return true;
            };
            if matches!(declaration.declarations.as_slice(),
                [VariableDeclarator { pattern: BindingPattern::Identifier(name), .. }]
                    if name == STREAM_MODULE_BINDING)
            {
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed != 1 {
            return Err(invalid());
        }
        struct StreamReferences;
        impl Walk for StreamReferences {
            fn expression(&mut self, expression: &mut Expression) -> Outcome {
                if matches!(expression, Expression::Identifier(name) if name == STREAM_MODULE_BINDING)
                {
                    *expression = Expression::Call {
                        callee: Box::new(Expression::Identifier("%NativeStreamModule".into())),
                        arguments: Vec::new(),
                        span: None,
                        diagnostic_site: Default::default(),
                    };
                    return Ok(());
                }
                walk_expression(self, expression)
            }
        }
        StreamReferences.statements(&mut rewritten.body)?;
    }
    if matches!(
        native,
        NativeBuiltinModule::Stream
            | NativeBuiltinModule::StreamPromises
            | NativeBuiltinModule::Fs
            | NativeBuiltinModule::FsPromises
    ) {
        // Node/Web adapters and filesystem streams must use the
        // same constructors as a public stream/web import. Keep this as a
        // private lazy dependency; obtaining Stream does not create
        // a Web stream or initialize a second realm of stream classes.
        let span = SourceSpan::new(0, 0, 1, 1, 1, 1);
        let dependency = Expression::Call {
            callee: Box::new(Expression::Identifier("%NativeWebStreamsModule".into())),
            arguments: Vec::new(),
            span: Some(span),
            diagnostic_site: Default::default(),
        };
        let mut replaced = false;
        for statement in &mut rewritten.body {
            let Statement::VariableDeclaration(declaration) = statement else {
                continue;
            };
            for declarator in &mut declaration.declarations {
                if !matches!(&declarator.pattern, BindingPattern::Identifier(name) if name == WEB_STREAMS_BINDING)
                {
                    continue;
                }
                if replaced || declaration.kind != VariableDeclarationKind::Const {
                    return Err(invalid());
                }
                declarator.initializer = Some(dependency.clone());
                replaced = true;
            }
        }
        if !replaced {
            rewritten.body.insert(
                0,
                Statement::VariableDeclaration(VariableDeclaration {
                    kind: VariableDeclarationKind::Const,
                    declarations: vec![VariableDeclarator {
                        pattern: BindingPattern::Identifier(WEB_STREAMS_BINDING.into()),
                        initializer: Some(dependency),
                        span,
                    }],
                    span,
                }),
            );
        }
    }
    native_module_loader::defer_modules_with_runtime_sources(&mut rewritten, true)?;
    Ok(rewritten)
}

fn rewrite_module_objects(tree: &SyntaxTree) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    rewrite_module_objects_with_runtime_sources(tree, false, false)
}

fn rewrite_module_objects_with_runtime_sources(
    tree: &SyntaxTree,
    retain_runtime_sources: bool,
    preserve_runtime_requires: bool,
) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    rewrite_module_objects_with_options(
        tree,
        retain_runtime_sources,
        preserve_runtime_requires,
        true,
    )
}

fn rewrite_module_objects_with_options(
    tree: &SyntaxTree,
    retain_runtime_sources: bool,
    preserve_runtime_requires: bool,
    allow_fs_module_object: bool,
) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    rewrite_module_objects_with_substitutions(
        tree,
        retain_runtime_sources,
        preserve_runtime_requires,
        allow_fs_module_object,
        &[],
    )
}

fn rewrite_module_objects_with_substitutions(
    tree: &SyntaxTree,
    retain_runtime_sources: bool,
    preserve_runtime_requires: bool,
    allow_fs_module_object: bool,
    native_substitutions: &[(PureModule, &'static str)],
) -> Result<Option<SyntaxTree>, LoweringPipelineError> {
    let fs_rewritten = if preserve_runtime_requires {
        None
    } else if !allow_fs_module_object {
        fs_module::rewrite_direct_fs_calls(tree)?
    } else if retain_runtime_sources {
        fs_module::rewrite_fs_requires_with_runtime_sources(tree, true)?
    } else {
        fs_module::rewrite_fs_requires(tree)?
    };
    let tree = fs_rewritten.as_ref().unwrap_or(tree);
    if !tree
        .body
        .iter()
        .any(|statement| BUILTIN_REQUIRE_SEARCH.in_statement(statement))
    {
        return Ok(fs_rewritten);
    }
    let mut root = BTreeSet::new();
    var_names(&tree.body, &mut root);
    lexical_names(&tree.body, &mut root);
    if fs_module::mutates_global_require(tree) {
        root.insert("require".to_string());
    }
    for statement in &tree.body {
        if let Statement::Import(import) = statement {
            root.extend(
                import
                    .clause
                    .binding_names()
                    .into_iter()
                    .map(str::to_string),
            );
        }
    }
    let mut rewritten = tree.clone();
    let mut rewriter = BuiltinRewriter {
        scopes: vec![root.clone()],
        modules: BTreeSet::new(),
        preserve_runtime_requires,
        engine_module: retain_runtime_sources,
    };
    // Every free CJS stream load uses the shared module. Constructor syntax
    // cannot prove the methods, iterator protocol or lifecycle a stream will
    // need later, so withholding direct destructures split equivalent
    // programs between incompatible implementations (bd-305gi.2).
    let events_claimed = if root.contains("require") || preserve_runtime_requires {
        BTreeSet::new()
    } else {
        facade_claimed_events_declarators(&tree.body)
    };
    let mut claimed = events_claimed.clone();
    if !root.contains("require") && !preserve_runtime_requires {
        claimed.extend(zlib_module::claimed_declarators(&tree.body));
        if tree.goal == crate::ast::ParseGoal::Module {
            claimed.extend(facade_claimed_querystring_declarators(&tree.body));
            claimed.extend(facade_claimed_timers_promises_declarators(&tree.body));
        }
    }
    for (index, statement) in rewritten.body.iter_mut().enumerate() {
        let held = take_claimed_initializers(statement, index, &claimed);
        let outcome = rewriter.statement(statement);
        restore_claimed_initializers(statement, held);
        outcome?;
    }
    // The final loader pass also defers these private dependencies. Their
    // declarations precede the dependent loader, but initialization is on use.
    if rewriter.modules.contains(&PureModule::Assert) {
        rewriter.modules.insert(PureModule::Util);
    }
    // And events and string_decoder before stream, which reads both.
    if rewriter.modules.contains(&PureModule::Stream) {
        rewriter.modules.insert(PureModule::Events);
        rewriter.modules.insert(PureModule::StringDecoder);
    }
    // Readline shares both the native emitter and the streaming text decoder.
    // Their initialization is deferred by the same final loader pass.
    if rewriter.modules.contains(&PureModule::Readline) {
        rewriter.modules.insert(PureModule::Events);
        rewriter.modules.insert(PureModule::StringDecoder);
    }
    if rewriter.modules.contains(&PureModule::Events) && !events_claimed.is_empty() {
        // The full module exposes mutable constructor settings and helpers.
        // A second alias must read those same values instead of folding a
        // setting or calling an elided helper. This also covers the Events
        // dependency exposed by a first-class Stream or Readline module.
        for (index, statement) in rewritten.body.iter_mut().enumerate() {
            let mut held = take_claimed_initializers(statement, index, &events_claimed);
            let outcome = held
                .iter_mut()
                .try_for_each(|(_, initializer)| rewriter.expression(initializer));
            restore_claimed_initializers(statement, held);
            outcome?;
        }
    }
    if rewriter.modules.is_empty() {
        return Ok(fs_rewritten);
    }
    let span = rewritten.body.first().map_or_else(
        || SourceSpan::new(0, 0, 1, 1, 1, 1),
        |statement| *statement.span(),
    );
    let mut declarations = Vec::new();
    for module in rewriter.modules {
        // Source-only modules such as readline still use this transform in
        // CommonJS. Their shared dependencies must use the retained providers
        // too; a private Events initializer would reset public module state.
        let native_dependency = native_substitutions
            .iter()
            .find_map(|(substituted, intrinsic)| (*substituted == module).then_some(*intrinsic))
            .or(match (preserve_runtime_requires, module) {
                (true, PureModule::Events) => Some("%NativeEventsModule"),
                (true, PureModule::StringDecoder) => Some("%NativeStringDecoderModule"),
                _ => None,
            });
        declarations.push(Statement::VariableDeclaration(VariableDeclaration {
            kind: VariableDeclarationKind::Const,
            declarations: vec![VariableDeclarator {
                pattern: BindingPattern::Identifier(module.binding().to_string()),
                initializer: Some(if let Some(intrinsic) = native_dependency {
                    Expression::Call {
                        callee: Box::new(Expression::Identifier(intrinsic.to_string())),
                        arguments: Vec::new(),
                        span: Some(span),
                        diagnostic_site: Default::default(),
                    }
                } else if retain_runtime_sources {
                    module_source_with_runtime_sources(&root, module, true)?
                } else {
                    module_source(&root, module)?
                }),
                span,
            }],
            span,
        }));
    }
    declarations.append(&mut rewritten.body);
    rewritten.body = declarations;
    Ok(Some(rewritten))
}

/// Top-level CommonJS `events` declarators that the existing finite
/// lowering facade has proved safe to consume. Keep their initializers intact
/// during pure-module rewriting so the authenticated EventEmitter lowering
/// can see the original require shape. The `once` helper always uses the cached
/// module: even two-argument calls must perform public listener registration
/// and async Promise adoption. Some legacy recognizers confirm an alias after
/// just one matching use; an elided module binding would then
/// be undefined at every ordinary use. Require a const binding and prove all
/// its uses, including initialization order, before withholding its initializer.
fn facade_claimed_events_declarators(body: &[Statement]) -> BTreeSet<(usize, usize)> {
    const EVENTS: Search = Search {
        statement: |_| false,
        expression: |expression| {
            matches!(
                builtin_require_member(expression),
                Some((PureModule::Events, None))
            )
        },
    };
    if !body.iter().any(|statement| EVENTS.in_statement(statement))
        || events_facade_has_dynamic_observer(body)
    {
        return BTreeSet::new();
    }
    let lookup = BTreeMap::new();
    let emitters = super::confirmed_event_emitter_bindings(body, &lookup);
    let modules = super::confirmed_events_module_aliases(body, &lookup);
    let mut claimed = BTreeSet::new();

    for (statement_index, statement) in body.iter().enumerate() {
        let Statement::VariableDeclaration(declaration) = statement else {
            continue;
        };
        if declaration.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (declarator_index, declarator) in declaration.declarations.iter().enumerate() {
            let Some(initializer) = &declarator.initializer else {
                continue;
            };
            let finite = |local: &str, surface| {
                !super::module_alias_has_predeclaration_hazard(
                    body,
                    statement_index,
                    declarator_index,
                    local,
                    surface,
                    &lookup,
                ) && !body.iter().any(|statement| {
                    super::module_alias_statement_has_rejected_use(statement, local, surface)
                }) && !events_alias_calls_once(body, local)
            };
            match &declarator.pattern {
                BindingPattern::Identifier(local)
                    if (emitters.contains(local)
                        && (super::is_require_event_emitter_member_initializer(
                            initializer,
                            &lookup,
                        ) || super::is_require_events_module_initializer(
                            initializer,
                            &lookup,
                        )))
                        || (modules.contains(local)
                            && super::is_require_events_module_initializer(
                                initializer,
                                &lookup,
                            )
                            && finite(
                                local,
                                super::LoweringOnlyModuleAliasSurface::EventsModule,
                            )) =>
                {
                    claimed.insert((statement_index, declarator_index));
                }
                BindingPattern::ObjectPattern(properties)
                    if super::is_require_events_module_initializer(initializer, &lookup) =>
                {
                    let all_claimed = !properties.is_empty()
                        && properties.iter().all(|property| {
                            if property.computed {
                                return false;
                            }
                            let BindingPattern::Identifier(local) = &property.value else {
                                return false;
                            };
                            match super::well_formed_static_name(&property.key) {
                                Some("EventEmitter") => emitters.contains(local),
                                _ => false,
                            }
                        });
                    if all_claimed {
                        claimed.insert((statement_index, declarator_index));
                    }
                }
                _ => {}
            }
        }
    }
    claimed
}

fn alias_only_direct_facade_calls(
    body: &[Statement],
    decl_stmt: usize,
    decl_idx: usize,
    local: &str,
    valid_callee: impl Fn(&Expression) -> bool,
) -> bool {
    struct Checker<'a, F> {
        local: &'a str,
        valid_callee: F,
        scopes: Vec<BTreeSet<String>>,
        saw_call: bool,
        escaped: bool,
    }

    impl<F: Fn(&Expression) -> bool> Checker<'_, F> {
        fn scoped(
            &mut self,
            names: BTreeSet<String>,
            walk: impl FnOnce(&mut Self) -> Outcome,
        ) -> Outcome {
            self.scopes.push(names);
            let outcome = walk(self);
            self.scopes.pop();
            outcome
        }

        fn shadowed(&self) -> bool {
            self.scopes.iter().any(|scope| scope.contains(self.local))
        }
    }

    impl<F: Fn(&Expression) -> bool> Walk for Checker<'_, F> {
        scoped_walk!();

        fn statement(&mut self, statement: &mut Statement) -> Outcome {
            let names = |pattern: &BindingPattern| {
                pattern
                    .binding_names()
                    .into_iter()
                    .map(str::to_string)
                    .collect::<BTreeSet<_>>()
            };
            let head = match &*statement {
                Statement::For(statement) => match statement.init.as_deref() {
                    Some(Statement::VariableDeclaration(declaration)) => declaration
                        .declarations
                        .iter()
                        .flat_map(|declarator| names(&declarator.pattern))
                        .collect(),
                    _ => BTreeSet::new(),
                },
                Statement::ForIn(statement) if statement.binding_kind.is_some() => {
                    names(&statement.binding)
                }
                Statement::ForOf(statement) if statement.binding_kind.is_some() => {
                    names(&statement.binding)
                }
                _ => BTreeSet::new(),
            };
            if head.is_empty() {
                return walk_statement(self, statement);
            }
            self.scoped(head, |walker| walk_statement(walker, statement))
        }

        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            if let Expression::Call {
                callee, arguments, ..
            } = expression
                && !self.shadowed()
                && (self.valid_callee)(callee)
            {
                self.saw_call = true;
                for argument in arguments {
                    self.expression(argument)?;
                }
                return Ok(());
            }
            if let Expression::Identifier(name) = expression
                && name == self.local
                && !self.shadowed()
            {
                self.escaped = true;
                return Ok(());
            }
            walk_expression(self, expression)
        }
    }

    let mut before_checker = Checker {
        local,
        valid_callee: |_: &Expression| false,
        scopes: Vec::new(),
        saw_call: false,
        escaped: false,
    };
    for statement in &body[..decl_stmt] {
        let mut copy = statement.clone();
        if before_checker.statement(&mut copy).is_err() || before_checker.escaped {
            return false;
        }
    }
    if let Statement::VariableDeclaration(declaration) = &body[decl_stmt] {
        for (index, declarator) in declaration.declarations.iter().enumerate() {
            let mut pattern = declarator.pattern.clone();
            if before_checker.pattern(&mut pattern).is_err() || before_checker.escaped {
                return false;
            }
            if index <= decl_idx
                && let Some(initializer) = &declarator.initializer
            {
                let mut expr = initializer.clone();
                if before_checker.expression(&mut expr).is_err() || before_checker.escaped {
                    return false;
                }
            }
        }
    }
    let mut after_checker = Checker {
        local,
        valid_callee,
        scopes: Vec::new(),
        saw_call: false,
        escaped: false,
    };
    if let Statement::VariableDeclaration(declaration) = &body[decl_stmt] {
        for declarator in declaration.declarations.iter().skip(decl_idx + 1) {
            let mut pattern = declarator.pattern.clone();
            if after_checker.pattern(&mut pattern).is_err() || after_checker.escaped {
                return false;
            }
            if let Some(initializer) = &declarator.initializer {
                let mut expr = initializer.clone();
                if after_checker.expression(&mut expr).is_err() || after_checker.escaped {
                    return false;
                }
            }
        }
    }
    for statement in &body[decl_stmt + 1..] {
        let mut copy = statement.clone();
        if after_checker.statement(&mut copy).is_err() || after_checker.escaped {
            return false;
        }
    }
    after_checker.saw_call && !after_checker.escaped
}

fn facade_claimed_querystring_declarators(body: &[Statement]) -> BTreeSet<(usize, usize)> {
    struct Uses(usize);
    impl Walk for Uses {
        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            if matches!(
                builtin_require_member(expression),
                Some((PureModule::Querystring, None))
            ) {
                self.0 += 1;
            }
            walk_expression(self, expression)
        }
    }
    let mut uses = Uses(0);
    if uses.statements(&mut body.to_vec()).is_err() || uses.0 == 0 {
        return BTreeSet::new();
    }
    let confirmed = super::confirmed_querystring_module_aliases(body, &BTreeMap::new());
    let mut claimed = BTreeSet::new();
    for (i, statement) in body.iter().enumerate() {
        let Statement::VariableDeclaration(declaration) = statement else {
            continue;
        };
        if declaration.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (j, declarator) in declaration.declarations.iter().enumerate() {
            let BindingPattern::Identifier(local) = &declarator.pattern else {
                continue;
            };
            if !local.starts_with("%core_import_") {
                continue;
            }
            let single: BTreeSet<String> = std::iter::once(local.clone()).collect();
            if confirmed.contains(local)
                && declarator.initializer.as_ref().is_some_and(|initializer| {
                    matches!(
                        builtin_require_member(initializer),
                        Some((PureModule::Querystring, None))
                    )
                })
                && alias_only_direct_facade_calls(body, i, j, local, |callee| {
                    super::is_querystring_alias_method_callee(callee, &single)
                })
            {
                claimed.insert((i, j));
            }
        }
    }
    if uses.0 == claimed.len() {
        claimed
    } else {
        BTreeSet::new()
    }
}

fn facade_claimed_timers_promises_declarators(body: &[Statement]) -> BTreeSet<(usize, usize)> {
    struct Uses {
        promises: usize,
        timers: usize,
    }
    impl Walk for Uses {
        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            match builtin_require_member(expression) {
                Some((PureModule::Timers, Some("promises"))) => self.promises += 1,
                Some((PureModule::Timers, None)) => self.timers += 1,
                _ => {}
            }
            walk_expression(self, expression)
        }
    }
    let mut uses = Uses {
        promises: 0,
        timers: 0,
    };
    if uses.statements(&mut body.to_vec()).is_err() || uses.promises == 0 || uses.timers > 0 {
        return BTreeSet::new();
    }
    let confirmed = super::confirmed_timers_promises_module_aliases(body, &BTreeMap::new());
    let mut claimed = BTreeSet::new();
    for (i, statement) in body.iter().enumerate() {
        let Statement::VariableDeclaration(declaration) = statement else {
            continue;
        };
        if declaration.kind != VariableDeclarationKind::Const {
            continue;
        }
        for (j, declarator) in declaration.declarations.iter().enumerate() {
            let BindingPattern::Identifier(local) = &declarator.pattern else {
                continue;
            };
            if !local.starts_with("%core_import_") {
                continue;
            }
            let single: BTreeSet<String> = std::iter::once(local.clone()).collect();
            if confirmed.contains(local)
                && declarator.initializer.as_ref().is_some_and(|initializer| {
                    matches!(
                        builtin_require_member(initializer),
                        Some((PureModule::Timers, Some("promises")))
                    )
                })
                && alias_only_direct_facade_calls(body, i, j, local, |callee| {
                    super::is_timers_promises_alias_method_callee(callee, &single)
                })
            {
                claimed.insert((i, j));
            }
        }
    }
    if uses.promises == claimed.len() {
        claimed
    } else {
        BTreeSet::new()
    }
}

/// Finite aliases cannot account for exports changed by generated code or a
/// second loader. Keep their ordinary cached module values whenever such an
/// observer is present; the normal rewriter still preserves lexical shadows.
fn events_facade_has_dynamic_observer(body: &[Statement]) -> bool {
    struct Observer(bool);
    impl Walk for Observer {
        fn statement(&mut self, statement: &mut Statement) -> Outcome {
            self.0 |= matches!(statement, Statement::Import(_) | Statement::With(_));
            walk_statement(self, statement)
        }

        fn pattern(&mut self, pattern: &mut BindingPattern) -> Outcome {
            if let BindingPattern::ObjectPattern(properties) = pattern {
                self.0 |= properties.iter().any(|property| {
                    property.computed
                        || super::well_formed_static_name(&property.key) == Some("constructor")
                });
            }
            walk_pattern(self, pattern)
        }

        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            self.0 |= matches!(expression, Expression::Identifier(name)
                if matches!(name.as_str(), "eval" | "Function" | "globalThis" | "global"
                    | "self" | "window" | "Reflect" | "Object" | "process" | "module" | "exports"))
                || matches!(
                    expression,
                    Expression::This | Expression::SloppyThis | Expression::Raw(_)
                );
            if let Expression::Member {
                property, computed, ..
            }
            | Expression::OptionalMember {
                property, computed, ..
            } = expression
            {
                self.0 |=
                    *computed || super::well_formed_static_name(property) == Some("constructor");
            }
            if self.0 {
                Ok(())
            } else {
                walk_expression(self, expression)
            }
        }
    }
    let mut observer = Observer(false);
    body.iter()
        .any(|statement| observer.statement(&mut statement.clone()).is_err() || observer.0)
}

/// A native wait cannot replace an observable call to `events.once`, even
/// without options: it skips overridden registration APIs, newListener and
/// async adoption. Walk default parameters and computed keys too. A shadowed
/// call can conservatively select the full module, but the actual rewrite
/// still resolves every require and alias in its lexical scope.
fn events_alias_calls_once(body: &[Statement], local: &str) -> bool {
    struct OnceCall<'a> {
        local: &'a str,
        found: bool,
    }
    impl Walk for OnceCall<'_> {
        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            self.found |= super::is_events_alias_once_call(expression, self.local);
            if self.found {
                Ok(())
            } else {
                walk_expression(self, expression)
            }
        }
    }
    let mut calls = OnceCall {
        local,
        found: false,
    };
    body.iter()
        .any(|statement| calls.statement(&mut statement.clone()).is_err() || calls.found)
}

/// Take the initializers of `statement`'s claimed declarators out while the
/// rewrite walks it.
fn take_claimed_initializers(
    statement: &mut Statement,
    statement_index: usize,
    claimed: &BTreeSet<(usize, usize)>,
) -> Vec<(usize, Expression)> {
    let Statement::VariableDeclaration(declaration) = statement else {
        return Vec::new();
    };
    let mut held = Vec::new();
    for (declarator_index, declarator) in declaration.declarations.iter_mut().enumerate() {
        if claimed.contains(&(statement_index, declarator_index))
            && let Some(initializer) = declarator.initializer.take()
        {
            held.push((declarator_index, initializer));
        }
    }
    held
}

fn restore_claimed_initializers(statement: &mut Statement, held: Vec<(usize, Expression)>) {
    let Statement::VariableDeclaration(declaration) = statement else {
        return;
    };
    for (declarator_index, initializer) in held {
        if let Some(declarator) = declaration.declarations.get_mut(declarator_index) {
            declarator.initializer = Some(initializer);
        }
    }
}

// Fixed engine-owned sources only: no guest-controlled cache key and no
// unbounded growth with package count. Each source parses on its first request;
// unused modules allocate no AST. The retained syntax is never program-renamed.
fn module_syntax_source(module: PureModule) -> &'static NativeModuleSource {
    static UTIL: NativeModuleSource = NativeModuleSource::new("franken:util", UTIL_SOURCE);
    static EVENTS: NativeModuleSource = NativeModuleSource::new("franken:events", EVENTS_SOURCE);
    static ASSERT: NativeModuleSource = NativeModuleSource::new("franken:assert", ASSERT_SOURCE);
    static TIMERS: NativeModuleSource = NativeModuleSource::new("franken:timers", TIMERS_SOURCE);
    static DECODER: NativeModuleSource =
        NativeModuleSource::new("franken:string_decoder", STRING_DECODER_SOURCE);
    static VM: NativeModuleSource = NativeModuleSource::new("franken:vm", VM_SOURCE);
    static TTY: NativeModuleSource = NativeModuleSource::new("franken:tty", TTY_SOURCE);
    static PUNYCODE: NativeModuleSource =
        NativeModuleSource::new("franken:punycode", PUNYCODE_SOURCE);
    static PROCESS: NativeModuleSource =
        NativeModuleSource::new("franken:process", process_module::SOURCE);
    static READLINE: NativeModuleSource =
        NativeModuleSource::new("franken:readline", READLINE_SOURCE);
    static DIAGNOSTICS_CHANNEL: NativeModuleSource =
        NativeModuleSource::new("franken:diagnostics_channel", DIAGNOSTICS_CHANNEL_SOURCE);
    static ASYNC_HOOKS: NativeModuleSource =
        NativeModuleSource::new("franken:async_hooks", ASYNC_HOOKS_SOURCE);
    static BUFFER: NativeModuleSource = NativeModuleSource::new("franken:buffer", BUFFER_SOURCE);
    static QUERYSTRING: NativeModuleSource =
        NativeModuleSource::new("franken:querystring", QUERYSTRING_SOURCE);
    static ZLIB: NativeModuleSource = NativeModuleSource::new("franken:zlib", zlib_module::SOURCE);
    static STREAM: NativeModuleSource = NativeModuleSource::new("franken:stream", STREAM_SOURCE);
    static CONSUMERS: NativeModuleSource =
        NativeModuleSource::new("franken:stream/consumers", STREAM_CONSUMERS_SOURCE);
    static WEB_STREAMS: NativeModuleSource =
        NativeModuleSource::new("franken:stream/web", WEB_STREAMS_SOURCE);
    match module {
        PureModule::Util => &UTIL,
        PureModule::Events => &EVENTS,
        PureModule::Assert => &ASSERT,
        PureModule::Timers => &TIMERS,
        PureModule::StringDecoder => &DECODER,
        PureModule::Readline => &READLINE,
        PureModule::DiagnosticsChannel => &DIAGNOSTICS_CHANNEL,
        PureModule::AsyncHooks => &ASYNC_HOOKS,
        PureModule::Vm => &VM,
        PureModule::Tty => &TTY,
        PureModule::Punycode => &PUNYCODE,
        PureModule::Process => &PROCESS,
        PureModule::Buffer => &BUFFER,
        PureModule::Querystring => &QUERYSTRING,
        PureModule::Zlib => &ZLIB,
        PureModule::Stream => &STREAM,
        PureModule::StreamConsumers => &CONSUMERS,
        PureModule::WebStreams => &WEB_STREAMS,
        PureModule::Core(module) => module.syntax(),
    }
}

fn parse_module_source(module: PureModule) -> Result<Expression, LoweringPipelineError> {
    module_syntax_source(module).expression()
}

/// UTIL_SOURCE parsed, with its intrinsics renamed and the globals the
/// program declares (`program_names`) read through `globalThis`.
fn module_source(
    program_names: &BTreeSet<String>,
    module: PureModule,
) -> Result<Expression, LoweringPipelineError> {
    module_source_with_runtime_sources(program_names, module, false)
}

fn module_source_with_runtime_sources(
    program_names: &BTreeSet<String>,
    module: PureModule,
    retain_runtime_sources: bool,
) -> Result<Expression, LoweringPipelineError> {
    let shared = match module {
        PureModule::Buffer => Some("%NativeBufferModule"),
        PureModule::WebStreams => Some("%NativeWebStreamsModule"),
        PureModule::Zlib => Some("%NativeZlibModule"),
        _ => None,
    };
    if let Some(provider) = shared
        && !retain_runtime_sources
    {
        // Every public and bridge-private load must share the retained
        // factory. Its native publication captures the private stream brand
        // before exports escape and checks module authority on each load.
        // The authenticated factory itself retains source below, so this
        // forwarding path cannot recursively initialize the same provider.
        return Ok(Expression::Call {
            callee: Box::new(Expression::Identifier(provider.into())),
            arguments: Vec::new(),
            span: None,
            diagnostic_site: Default::default(),
        });
    }
    let mut expression = if retain_runtime_sources {
        module_syntax_source(module).runtime_expression()?
    } else {
        parse_module_source(module)?
    };
    if module == PureModule::Buffer {
        // Binary File native endings depend on the engine's deterministic
        // platform, not ambient process authority. Only this fixed factory
        // receives the private operation; guest process reads keep their
        // ordinary ProcessShapeRead requirement.
        let mut platform = NativeBufferPlatform(0);
        platform.expression(&mut expression)?;
        if platform.0 != 1 {
            return Err(LoweringPipelineError::InvariantViolation {
                detail: "the native Buffer platform expression is invalid",
            });
        }
        if retain_runtime_sources {
            expression = native_buffer_bindings(expression)?;
        }
    }
    let globals: &[&str] = match module {
        PureModule::Util => &MODULE_GLOBALS,
        PureModule::Events => &EVENTS_GLOBALS,
        PureModule::Assert => &ASSERT_GLOBALS,
        PureModule::Timers => &TIMERS_GLOBALS,
        PureModule::StringDecoder => &STRING_DECODER_GLOBALS,
        PureModule::Readline => &READLINE_GLOBALS,
        PureModule::DiagnosticsChannel => &DIAGNOSTICS_CHANNEL_GLOBALS,
        PureModule::AsyncHooks => &ASYNC_HOOKS_GLOBALS,
        PureModule::Vm => &VM_GLOBALS,
        PureModule::Tty => &TTY_GLOBALS,
        PureModule::Punycode => &PUNYCODE_GLOBALS,
        PureModule::Process => &process_module::GLOBALS,
        PureModule::Buffer => &BUFFER_GLOBALS,
        PureModule::Querystring => &[],
        PureModule::Zlib => &zlib_module::GLOBALS,
        PureModule::Stream => &STREAM_GLOBALS,
        PureModule::StreamConsumers => &STREAM_CONSUMERS_GLOBALS,
        PureModule::WebStreams => &WEB_STREAMS_GLOBALS,
        PureModule::Core(module) => module.globals(),
    };
    let mut renamer = ModuleRenamer {
        through_global_object: globals
            .iter()
            .filter(|name| program_names.contains(**name))
            // These identifiers are private lexical parameters in the
            // authenticated Buffer factory. Never redirect its originals to
            // user-replaceable globals while protecting other realm names.
            .filter(|name| {
                !(module == PureModule::Buffer
                    && retain_runtime_sources
                    && matches!(**name, "Buffer" | "Blob" | "File"))
            })
            .map(|name| (*name).to_string())
            .collect(),
    };
    renamer.expression(&mut expression)?;
    Ok(expression)
}

fn native_buffer_bindings(initializer: Expression) -> Result<Expression, LoweringPipelineError> {
    static SOURCE: NativeModuleSource = NativeModuleSource::new(
        "franken:native-buffer-bindings",
        NATIVE_BUFFER_BINDINGS_SOURCE,
    );
    let invalid = || LoweringPipelineError::InvariantViolation {
        detail: "the native Buffer constructor bindings are invalid",
    };
    let mut expression = SOURCE.runtime_expression()?;
    struct Bindings {
        initializer: Option<Expression>,
        constructors: usize,
    }
    impl Walk for Bindings {
        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            if let Expression::Identifier(name) = expression {
                match name.as_str() {
                    "__franken_native_buffer_source" => {
                        *expression = self.initializer.take().ok_or(
                            LoweringPipelineError::InvariantViolation {
                                detail: "the native Buffer initializer occurs more than once",
                            },
                        )?;
                        // Preserve the supplied source and its own lexical
                        // bindings; only the fixed template is rewritten.
                        return Ok(());
                    }
                    "__franken_native_buffer_constructor" => {
                        *name = "%NativeBufferConstructor".into();
                        self.constructors += 1;
                    }
                    "__franken_native_blob_constructor" => {
                        *name = "%NativeBlobConstructor".into();
                        self.constructors += 1;
                    }
                    "__franken_native_binary_primordials" => {
                        *name = "%NativeBinaryPrimordials".into();
                        self.constructors += 1;
                    }
                    _ => {}
                }
            }
            walk_expression(self, expression)
        }
    }
    let mut bindings = Bindings {
        initializer: Some(initializer),
        constructors: 0,
    };
    bindings.expression(&mut expression)?;
    if bindings.initializer.is_some() || bindings.constructors != 3 {
        return Err(invalid());
    }
    Ok(expression)
}

struct NativeBufferPlatform(usize);

impl Walk for NativeBufferPlatform {
    fn expression(&mut self, expression: &mut Expression) -> Outcome {
        if let Expression::Member {
            object,
            property,
            computed: false,
            span,
        } = expression
            && matches!(object.as_ref(), Expression::Identifier(name) if name == "process")
            && matches!(property.as_ref(), Expression::Identifier(name) if name == "platform")
        {
            let span = *span;
            *expression = Expression::Call {
                callee: Box::new(Expression::Identifier("%NativeBufferPlatform".into())),
                arguments: Vec::new(),
                span,
                diagnostic_site: Default::default(),
            };
            self.0 += 1;
            return Ok(());
        }
        walk_expression(self, expression)
    }
}

/// Gives an error its code, and makes it one that shows the code as those of
/// Node's own JavaScript do (baseline_interpreter/node_errors.rs).
const NODE_ERROR_INTRINSIC: &str = "%NodeError";

/// In the sources of the engine's modules `error.code = code` is how an error
/// gets its code. The files keep the plain assignment, with which they also run
/// in Node. `object['code'] = code` stays an assignment.
fn names_an_error_code(expression: &mut Expression) {
    let Expression::Assignment {
        operator: AssignmentOperator::Assign,
        left,
        right,
        ..
    } = expression
    else {
        return;
    };
    let Expression::Member {
        object,
        property,
        computed: false,
        ..
    } = left.as_mut()
    else {
        return;
    };
    if !matches!(object.as_ref(), Expression::Identifier(_))
        || !matches!(property.as_ref(), Expression::Identifier(name) if name == "code")
    {
        return;
    }
    let error = std::mem::replace(object.as_mut(), Expression::UndefinedLiteral);
    let code = std::mem::replace(right.as_mut(), Expression::UndefinedLiteral);
    *expression = Expression::Call {
        callee: Box::new(Expression::Identifier(NODE_ERROR_INTRINSIC.to_string())),
        arguments: vec![error, code],
        span: None,
        diagnostic_site: Default::default(),
    };
}

struct ModuleRenamer {
    through_global_object: BTreeSet<String>,
}

impl Walk for ModuleRenamer {
    fn expression(&mut self, expression: &mut Expression) -> Outcome {
        if let Expression::Identifier(name) = expression {
            if let Some((_, intrinsic)) = PLACEHOLDERS
                .iter()
                .chain(EVENTS_PLACEHOLDERS.iter())
                .chain(ASYNC_HOOKS_PLACEHOLDERS.iter())
                .chain(ASSERT_PLACEHOLDERS.iter())
                .chain(TIMERS_PLACEHOLDERS.iter())
                .chain(STREAM_PLACEHOLDERS.iter())
                .chain(PROFILE_PLACEHOLDERS.iter())
                .chain(MIME_PLACEHOLDERS.iter())
                .chain(READLINE_PLACEHOLDERS.iter())
                .chain(BUFFER_PLACEHOLDERS.iter())
                .chain(WEB_STREAMS_PLACEHOLDERS.iter())
                .chain(QUERYSTRING_PLACEHOLDERS.iter())
                .chain(zlib_module::PLACEHOLDERS.iter())
                .chain(core_modules::PLACEHOLDERS.iter())
                .find(|(placeholder, _)| placeholder == name)
            {
                *name = (*intrinsic).to_string();
            } else if let Some(intrinsic) = process_module::placeholder_intrinsic(name) {
                *name = intrinsic.to_string();
            } else if self.through_global_object.contains(name.as_str()) {
                let property = Expression::Identifier(std::mem::take(name));
                *expression = Expression::Member {
                    object: Box::new(Expression::Identifier("globalThis".to_string())),
                    property: Box::new(property),
                    computed: false,
                    span: None,
                };
            }
            return Ok(());
        }
        walk_expression(self, expression)?;
        names_an_error_code(expression);
        Ok(())
    }
}

struct BuiltinRewriter {
    /// Names declared in each enclosing scope, innermost last.
    scopes: Vec<BTreeSet<String>>,
    modules: BTreeSet<PureModule>,
    preserve_runtime_requires: bool,
    /// The source is the wrapper of a runtime module, not a program.
    engine_module: bool,
}

impl BuiltinRewriter {
    fn scoped(
        &mut self,
        names: BTreeSet<String>,
        walk: impl FnOnce(&mut Self) -> Outcome,
    ) -> Outcome {
        self.scopes.push(names);
        let outcome = walk(self);
        self.scopes.pop();
        outcome
    }

    /// Recognize builtin requests only when `require` is the free name.
    fn builtin_require(
        &self,
        expression: &Expression,
    ) -> Option<(PureModule, Option<&'static str>)> {
        if self.scopes.iter().any(|scope| scope.contains("require")) {
            return None;
        }
        let request = builtin_require_member(expression)?;
        // A program loads `process` and the modules of `core_modules` at run
        // time in every goal, so its files and imports share one object.
        if matches!(request.0, PureModule::Process | PureModule::Core(_)) && !self.engine_module {
            return None;
        }
        if self.preserve_runtime_requires
            && matches!(
                request.0,
                PureModule::Util
                    | PureModule::Events
                    | PureModule::Assert
                    | PureModule::Timers
                    | PureModule::StringDecoder
                    | PureModule::Readline
                    | PureModule::Buffer
                    | PureModule::Querystring
                    | PureModule::Zlib
                    | PureModule::DiagnosticsChannel
                    | PureModule::AsyncHooks
                    | PureModule::Stream
                    | PureModule::StreamConsumers
                    | PureModule::WebStreams
                    | PureModule::Tty
                    | PureModule::Vm
                    | PureModule::Punycode
            )
        {
            return None;
        }
        Some(request)
    }
}

/// Function, block, catch and switch scopes, as the `with` rewrite tracks
/// them.
macro_rules! scoped_walk {
    () => {
        fn block(&mut self, statements: &mut [Statement]) -> Outcome {
            let mut names = BTreeSet::new();
            lexical_names(statements, &mut names);
            self.scoped(names, |walker| walker.statements(statements))
        }

        fn catch_clause(&mut self, clause: &mut CatchClause) -> Outcome {
            let mut names: BTreeSet<String> = clause.parameter.iter().cloned().collect();
            lexical_names(&clause.body.body, &mut names);
            self.scoped(names, |walker| walker.statements(&mut clause.body.body))
        }

        fn switch_cases(&mut self, cases: &mut [SwitchCase]) -> Outcome {
            let mut names = BTreeSet::new();
            for case in cases.iter() {
                lexical_names(&case.consequent, &mut names);
            }
            self.scoped(names, |walker| walk_switch_cases(walker, cases))
        }

        fn function(&mut self, function: FunctionParts<'_>) -> Outcome {
            let mut names = BTreeSet::new();
            names.extend(function.own_name.map(str::to_string));
            for param in function.params.iter() {
                names.extend(
                    param
                        .pattern
                        .binding_names()
                        .into_iter()
                        .map(str::to_string),
                );
            }
            if let FunctionBody::Block(block) = &function.body {
                var_names(&block.body, &mut names);
                lexical_names(&block.body, &mut names);
            }
            self.scoped(names, |walker| walk_function(walker, function))
        }
    };
}

pub(super) use scoped_walk;

/// The names a `for`, `for-in` or `for-of` head binds for the loop: its
/// lexical initializer's, or its binding's.
fn loop_head_names(statement: &Statement, names: &mut BTreeSet<String>) {
    match statement {
        Statement::For(for_statement) => {
            if let Some(initializer) = &for_statement.init {
                let initializer: &Statement = initializer;
                lexical_names(std::slice::from_ref(initializer), names);
            }
        }
        Statement::ForIn(for_statement) => {
            names.extend(
                for_statement
                    .binding
                    .binding_names()
                    .into_iter()
                    .map(str::to_string),
            );
        }
        Statement::ForOf(for_statement) => {
            names.extend(
                for_statement
                    .binding
                    .binding_names()
                    .into_iter()
                    .map(str::to_string),
            );
        }
        _ => {}
    }
}

impl Walk for BuiltinRewriter {
    scoped_walk!();

    fn statement(&mut self, statement: &mut Statement) -> Outcome {
        let mut names = BTreeSet::new();
        loop_head_names(statement, &mut names);
        // A dynamic object environment can supply its own require.
        if matches!(statement, Statement::With(_)) {
            names.insert("require".to_string());
        }
        self.scoped(names, |walker| walk_statement(walker, statement))
    }

    fn class(
        &mut self,
        name: Option<&str>,
        super_class: Option<&mut Expression>,
        body: &mut [MethodDefinition],
    ) -> Outcome {
        let names = name.map(str::to_string).into_iter().collect();
        self.scoped(names, |walker| walk_class(walker, super_class, body))
    }

    fn expression(&mut self, expression: &mut Expression) -> Outcome {
        if let Some((kind, member)) = self.builtin_require(expression) {
            let module = Expression::Identifier(kind.binding().to_string());
            *expression = match member {
                None => module,
                Some(member) => Expression::Member {
                    object: Box::new(module),
                    property: Box::new(Expression::Identifier(member.to_string())),
                    computed: false,
                    span: None,
                },
            };
            self.modules.insert(kind);
            return Ok(());
        }
        walk_expression(self, expression)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The free names of an expression: identifiers no enclosing scope in it
    /// declares.
    struct FreeNames {
        scopes: Vec<BTreeSet<String>>,
        free: BTreeSet<String>,
    }

    impl FreeNames {
        fn scoped(
            &mut self,
            names: BTreeSet<String>,
            walk: impl FnOnce(&mut Self) -> Outcome,
        ) -> Outcome {
            self.scopes.push(names);
            let outcome = walk(self);
            self.scopes.pop();
            outcome
        }
    }

    impl Walk for FreeNames {
        scoped_walk!();

        /// A loop head's bindings are in scope in the loop, as the rewrite
        /// scopes them; without this every `for (let i ...)` counter read as
        /// a free name.
        fn statement(&mut self, statement: &mut Statement) -> Outcome {
            let mut names = BTreeSet::new();
            loop_head_names(statement, &mut names);
            self.scoped(names, |walker| walk_statement(walker, statement))
        }

        fn expression(&mut self, expression: &mut Expression) -> Outcome {
            if let Expression::Identifier(name) = expression {
                if !self
                    .scopes
                    .iter()
                    .any(|scope| scope.contains(name.as_str()))
                {
                    self.free.insert(name.clone());
                }
                return Ok(());
            }
            walk_expression(self, expression)
        }
    }

    pub(super) fn free_names(expression: &mut Expression) -> BTreeSet<String> {
        let mut walker = FreeNames {
            scopes: Vec::new(),
            free: BTreeSet::new(),
        };
        walker.expression(expression).expect("walks");
        // `undefined`, `NaN` and `Infinity` parse as identifier references
        // (b2a15dbab), but an unshadowed read of one folds to its constant
        // and a program cannot redeclare them at its top level: a module
        // never reads or protects them as globals.
        for constant in ["undefined", "NaN", "Infinity"] {
            walker.free.remove(constant);
        }
        // `object.#name` parses its private name as an identifier.
        walker.free.retain(|name| !name.starts_with('#'));
        walker.free
    }

    #[test]
    fn native_runtime_stream_source_metadata_reaches_ir3_without_legacy_capture() {
        struct SourceCount(usize);
        impl Walk for SourceCount {
            fn expression(&mut self, expression: &mut Expression) -> Outcome {
                if matches!(
                    expression,
                    Expression::Function {
                        source_text: Some(_),
                        ..
                    } | Expression::ArrowFunction {
                        source_text: Some(_),
                        ..
                    } | Expression::ClassExpression {
                        source_text: Some(_),
                        ..
                    }
                ) {
                    self.0 += 1;
                }
                walk_expression(self, expression)
            }
        }
        for legacy_module in [PureModule::Stream, PureModule::WebStreams] {
            let mut legacy = parse_module_source(legacy_module).unwrap();
            let mut count = SourceCount(0);
            count.expression(&mut legacy).unwrap();
            assert_eq!(
                count.0, 0,
                "legacy facade source remains native-display-only"
            );
        }
        let tree = native_runtime_module_tree(NativeBuiltinModule::Stream).unwrap();
        let context =
            super::super::LoweringContext::new("native-source", "source-metadata", "builtin-only")
                .with_authenticated_commonjs_runtime_bindings()
                .with_preserved_runtime_module_loads();
        let ir0 =
            crate::ir_contract::Ir0Module::from_syntax_tree(tree, "\0franken-engine/native-stream");
        let module = super::super::lower_ir0_to_ir3(&ir0, &context).unwrap().ir3;
        let closed_sources: Vec<_> = module
            .function_sources
            .iter()
            .filter_map(|(index, text)| {
                (module.function_table[*index as usize].name.as_deref() == Some("closed"))
                    .then_some(text.as_str())
            })
            .collect();
        assert!(
            closed_sources
                .iter()
                .any(|text| text.starts_with("closed(") && text.contains("this._readableState")),
            "the canonical receiver-owned getter retains its exact method source"
        );
        assert!(
            !closed_sources
                .iter()
                .any(|text| text.starts_with("get closed(")),
            "the Stream provider must not compile a second private Web factory"
        );
        let tree = native_runtime_module_tree(NativeBuiltinModule::StreamWeb).unwrap();
        let ir0 = crate::ir_contract::Ir0Module::from_syntax_tree(
            tree,
            "\0franken-engine/native-stream/web",
        );
        let web = super::super::lower_ir0_to_ir3(&ir0, &context).unwrap().ir3;
        assert!(
            web.function_sources.iter().any(|(index, text)| {
                web.function_table[*index as usize].name.as_deref() == Some("closed")
                    && text.as_str().starts_with("get closed(")
            }),
            "the canonical Web provider retains its distinct class-accessor source"
        );
        for legacy_module in [PureModule::Stream, PureModule::WebStreams] {
            let mut legacy_again = parse_module_source(legacy_module).unwrap();
            let mut count = SourceCount(0);
            count.expression(&mut legacy_again).unwrap();
            assert_eq!(
                count.0, 0,
                "runtime metadata cannot contaminate the legacy cache"
            );
        }
    }

    #[test]
    fn authenticated_commonjs_native_source_loads_keep_runtime_identity() {
        for name in [
            "util",
            "util/types",
            "events",
            "assert",
            "assert/strict",
            "timers",
            "timers/promises",
            "string_decoder",
            "buffer",
            "stream",
            "stream/promises",
            "stream/consumers",
            "stream/web",
        ] {
            for specifier in [name.to_string(), format!("node:{name}")] {
                assert!(NativeBuiltinModule::from_specifier(&specifier).is_some());
                let source = format!("const api = require('{specifier}'); globalThis.api = api;");
                let tree = crate::parser_api_stability::parse_script(&source).unwrap();
                assert!(
                    rewrite_commonjs_util_requires(&tree).unwrap().is_none(),
                    "authenticated CommonJS must use the retained provider for {specifier}"
                );
            }
        }
        for specifier in ["events", "node:buffer"] {
            let source = format!("const api = require('{specifier}'); globalThis.api = api;");
            let tree = crate::parser_api_stability::parse_script(&source).unwrap();
            assert!(rewrite_util_requires(&tree).unwrap().is_some());
        }
        assert!(native_runtime_module_tree(NativeBuiltinModule::Events).is_ok());
        assert!(
            native_runtime_module_source_bytes(NativeBuiltinModule::Events).unwrap()
                > EVENTS_SOURCE.len()
        );
    }

    #[test]
    fn native_web_and_consumer_sources_share_only_the_canonical_web_dependency() {
        struct Dependencies {
            web: usize,
        }
        impl Walk for Dependencies {
            fn expression(&mut self, expression: &mut Expression) -> Outcome {
                if matches!(expression, Expression::Identifier(name) if name == "%NativeWebStreamsModule")
                {
                    self.web += 1;
                }
                walk_expression(self, expression)
            }
        }
        for native in [
            NativeBuiltinModule::Stream,
            NativeBuiltinModule::StreamPromises,
            NativeBuiltinModule::Fs,
            NativeBuiltinModule::FsPromises,
        ] {
            let mut tree = native_runtime_module_tree(native).unwrap();
            let mut dependencies = Dependencies { web: 0 };
            dependencies.statements(&mut tree.body).unwrap();
            assert_eq!(
                dependencies.web, 1,
                "one canonical dependency for {native:?}"
            );
        }
        for (native, source_bytes) in [
            (
                NativeBuiltinModule::Buffer,
                BUFFER_SOURCE.len() + NATIVE_BUFFER_BINDINGS_SOURCE.len(),
            ),
            (
                NativeBuiltinModule::StreamConsumers,
                STREAM_CONSUMERS_SOURCE.len(),
            ),
            (NativeBuiltinModule::StreamWeb, WEB_STREAMS_SOURCE.len()),
        ] {
            assert!(native_runtime_module_source_bytes(native).unwrap() > source_bytes);
            let mut tree = native_runtime_module_tree(native).unwrap();
            let mut dependencies = Dependencies { web: 0 };
            dependencies.statements(&mut tree.body).unwrap();
            assert_eq!(
                dependencies.web, 0,
                "the canonical factory must not recurse"
            );
        }
        assert_eq!(
            intrinsic_capability("%NativeWebStreamsModule"),
            Some("builtin:NativeWebStreamsModule")
        );
        assert_eq!(intrinsic_capability("__franken_native_web_streams"), None);
    }

    #[test]
    fn native_readline_factories_keep_canonical_dependencies() {
        struct Dependencies {
            events: usize,
            decoder: usize,
            private_constructor: usize,
        }
        impl Walk for Dependencies {
            fn expression(&mut self, expression: &mut Expression) -> Outcome {
                if let Expression::Identifier(name) = expression {
                    match name.as_str() {
                        "%NativeEventsModule" => self.events += 1,
                        "%NativeStringDecoderModule" => self.decoder += 1,
                        "%EventsConstructorRef" => self.private_constructor += 1,
                        _ => {}
                    }
                }
                walk_expression(self, expression)
            }
        }
        for name in ["readline", "readline/promises"] {
            let native = NativeBuiltinModule::from_specifier(name).unwrap();
            let tree = crate::parser_api_stability::parse_script(&format!(
                "const api = require('{name}'); globalThis.api = api;"
            ))
            .unwrap();
            assert!(
                rewrite_commonjs_util_requires(&tree).unwrap().is_none(),
                "authenticated CommonJS must share the real native provider"
            );
            assert!(
                rewrite_util_requires(&tree).unwrap().is_some(),
                "script-only callers retain their existing supported rewrite"
            );
            let mut rewritten = native_runtime_module_tree(native).unwrap();
            let mut dependencies = Dependencies {
                events: 0,
                decoder: 0,
                private_constructor: 0,
            };
            dependencies.statements(&mut rewritten.body).unwrap();
            assert_eq!(dependencies.events, 1, "{name}");
            assert_eq!(dependencies.decoder, 1, "{name}");
            assert_eq!(dependencies.private_constructor, 0, "{name}");
            assert!(
                native_runtime_module_source_bytes(native).unwrap()
                    > READLINE_SOURCE.len() + include_str!("readline_cursor.js").len()
            );
        }
    }

    #[test]
    fn native_buffer_factory_preserves_accessors_without_ambient_process_authority() {
        let tree = native_runtime_module_tree(NativeBuiltinModule::Buffer)
            .expect("the complete native Buffer factory");
        let context =
            super::super::LoweringContext::new("native-buffer", "source-metadata", "builtin-only")
                .with_authenticated_commonjs_runtime_bindings()
                .with_preserved_runtime_module_loads();
        let ir0 =
            crate::ir_contract::Ir0Module::from_syntax_tree(tree, "\0franken-engine/native-buffer");
        let module = super::super::lower_ir0_to_ir3(&ir0, &context)
            .expect("Buffer construction does not require process-shape authority")
            .ir3;
        for expected in [
            "get name() { return state(this).name; }",
            "get lastModified() { return state(this).lastModified; }",
        ] {
            assert!(
                module
                    .function_sources
                    .values()
                    .any(|source| source.as_str().trim() == expected),
                "File accessors keep their immutable audit source: {expected}",
            );
        }
        for expected in [
            "builtin:OsPlatform",
            "builtin:NativeBufferConstructor",
            "builtin:NativeBlobConstructor",
            "builtin:NativeBinaryPrimordials",
        ] {
            assert!(module.instructions.iter().any(|instruction| matches!(
                instruction,
                crate::ir_contract::Ir3Instruction::HostCall { capability, .. }
                    if capability.0 == expected
            )));
        }
    }

    #[test]
    fn native_filesystem_factory_uses_canonical_stream_dependencies() {
        struct References {
            stream: usize,
            events: usize,
            decoder: usize,
            private_stream: usize,
        }
        impl Walk for References {
            fn expression(&mut self, expression: &mut Expression) -> Outcome {
                if let Expression::Identifier(name) = expression {
                    match name.as_str() {
                        "%NativeStreamModule" => self.stream += 1,
                        "%NativeEventsModule" => self.events += 1,
                        "%NativeStringDecoderModule" => self.decoder += 1,
                        STREAM_MODULE_BINDING => self.private_stream += 1,
                        _ => {}
                    }
                }
                walk_expression(self, expression)
            }
        }
        for native in [NativeBuiltinModule::Fs, NativeBuiltinModule::FsPromises] {
            let mut tree = native_runtime_module_tree(native).unwrap();
            assert!(
                tree.body.iter().all(|statement| {
                    !matches!(statement, Statement::VariableDeclaration(declaration)
                    if declaration.declarations.iter().any(|declarator|
                        matches!(&declarator.pattern, BindingPattern::Identifier(name)
                            if name == STREAM_MODULE_BINDING)))
                }),
                "the final composition cannot wrap the canonical Stream twice"
            );
            let mut references = References {
                stream: 0,
                events: 0,
                decoder: 0,
                private_stream: 0,
            };
            references.statements(&mut tree.body).unwrap();
            assert!(
                references.stream > 0,
                "file streams load the native shared provider"
            );
            assert_eq!(references.events, 1);
            assert_eq!(references.decoder, 1);
            assert_eq!(references.private_stream, 0);
            assert!(native_runtime_module_source_bytes(native).unwrap() > fs_module::SOURCE_BYTES);
        }
    }

    #[test]
    fn cached_syntax_matches_fresh_parses_for_every_pure_module() {
        for (module, label, source) in [
            (PureModule::Util, "franken:util", UTIL_SOURCE),
            (PureModule::Events, "franken:events", EVENTS_SOURCE),
            (PureModule::Assert, "franken:assert", ASSERT_SOURCE),
            (PureModule::Timers, "franken:timers", TIMERS_SOURCE),
            (
                PureModule::StringDecoder,
                "franken:string_decoder",
                STRING_DECODER_SOURCE,
            ),
            (PureModule::Readline, "franken:readline", READLINE_SOURCE),
            (
                PureModule::AsyncHooks,
                "franken:async_hooks",
                ASYNC_HOOKS_SOURCE,
            ),
            (
                PureModule::DiagnosticsChannel,
                "franken:diagnostics_channel",
                DIAGNOSTICS_CHANNEL_SOURCE,
            ),
            (PureModule::Vm, "franken:vm", VM_SOURCE),
            (PureModule::Tty, "franken:tty", TTY_SOURCE),
            (PureModule::Punycode, "franken:punycode", PUNYCODE_SOURCE),
            (
                PureModule::Process,
                "franken:process",
                process_module::SOURCE,
            ),
            (PureModule::Buffer, "franken:buffer", BUFFER_SOURCE),
            (
                PureModule::Querystring,
                "franken:querystring",
                QUERYSTRING_SOURCE,
            ),
            (PureModule::Zlib, "franken:zlib", zlib_module::SOURCE),
            (PureModule::Stream, "franken:stream", STREAM_SOURCE),
            (
                PureModule::StreamConsumers,
                "franken:stream/consumers",
                STREAM_CONSUMERS_SOURCE,
            ),
            (
                PureModule::WebStreams,
                "franken:stream/web",
                WEB_STREAMS_SOURCE,
            ),
        ] {
            let tree = CanonicalEs2020Parser
                .parse_with_options(
                    ParserSource {
                        label: label.into(),
                        text: source.into(),
                    },
                    ParseGoal::Script,
                    &ParserOptions::default(),
                )
                .expect("fresh reference parse");
            let [Statement::Expression(statement)] = tree.body.as_slice() else {
                panic!("one module expression for {label}");
            };
            let cached = parse_module_source(module).expect("cached module source");
            assert_eq!(
                cached, statement.expression,
                "exact syntax and spans for {label}"
            );
            assert_eq!(
                cached.canonical_value(),
                statement.expression.canonical_value(),
                "canonical syntax for {label}"
            );
            let runtime = module_syntax_source(module)
                .runtime_expression()
                .expect("runtime audit template parses");
            assert_eq!(
                runtime.canonical_value(),
                statement.expression.canonical_value(),
                "retaining audit ranges preserves canonical syntax for {label}"
            );
            assert_eq!(
                parse_module_source(module).unwrap(),
                cached,
                "runtime capture leaves legacy syntax untouched for {label}"
            );
        }
    }

    #[test]
    fn cached_syntax_does_not_share_guest_global_protection_or_loader_rewrites() {
        let pristine = parse_module_source(PureModule::Util).expect("base template");
        let names = BTreeSet::from(["Object".to_string(), "Promise".to_string()]);
        let mut protected = module_source(&names, PureModule::Util).expect("renamed clone");
        let protected_names = free_names(&mut protected);
        assert!(protected_names.contains("globalThis"));
        assert!(!protected_names.contains("Object"));
        assert!(!protected_names.contains("Promise"));
        let mut ordinary = module_source(&BTreeSet::new(), PureModule::Util).expect("fresh clone");
        let ordinary_names = free_names(&mut ordinary);
        assert!(ordinary_names.contains("Object"));
        assert!(ordinary_names.contains("Promise"));
        assert!(!ordinary_names.contains("globalThis"));

        let tree = CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "cache-loader-isolation.js".into(),
                    text: "const a = require('assert'); const u = require('util');".into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("program parse");
        rewrite_util_requires(&tree).expect("private dependency and loader rewrites");
        assert_eq!(parse_module_source(PureModule::Util).unwrap(), pristine);
    }

    #[test]
    fn async_storage_intrinsic_is_private_and_realm_globals_are_protected() {
        let globals: BTreeSet<_> = ASYNC_HOOKS_GLOBALS.iter().map(|s| s.to_string()).collect();
        let mut expected = globals.clone();
        expected.insert("__franken_async_frame".into());
        let mut source = parse_module_source(PureModule::AsyncHooks).unwrap();
        assert_eq!(free_names(&mut source), expected);
        let mut protected = module_source(&globals, PureModule::AsyncHooks).unwrap();
        assert_eq!(
            free_names(&mut protected),
            BTreeSet::from([
                "globalThis".into(),
                "%AsyncFrame".into(),
                NODE_ERROR_INTRINSIC.into()
            ])
        );
        assert_eq!(intrinsic_capability("__franken_async_frame"), None);
        assert_eq!(
            intrinsic_capability("%AsyncFrame"),
            Some("builtin:AsyncFrame")
        );
    }

    /// MODULE_GLOBALS lists every global UTIL_SOURCE reads; anything else
    /// it names is an intrinsic placeholder or `arguments`.
    #[test]
    fn module_globals_cover_the_module_source() {
        let mut expected: BTreeSet<String> =
            MODULE_GLOBALS.iter().map(|name| name.to_string()).collect();
        expected.extend(PLACEHOLDERS.iter().map(|(name, _)| name.to_string()));
        expected.insert("__franken_node_major".into());
        expected.insert("arguments".to_string());
        let free = free_names(&mut parse_module_source(PureModule::Util).expect("parses"));
        assert_eq!(free, expected);
    }

    /// A global the program declares is read through `globalThis`; the
    /// others keep their names.
    #[test]
    fn declared_globals_are_read_through_the_global_object() {
        let names = ["TextEncoder".to_string(), "unrelated".to_string()]
            .into_iter()
            .collect();
        let free = free_names(&mut module_source(&names, PureModule::Util).expect("builds"));
        assert!(!free.contains("TextEncoder"), "{free:?}");
        assert!(
            free.contains("TextDecoder") && free.contains("globalThis"),
            "{free:?}"
        );
        assert!(free.contains("%UtilInspect"), "{free:?}");
        assert!(free.contains("%NodeBuiltinMajor"), "{free:?}");
        assert!(!free.contains("__franken_node_major"), "{free:?}");
    }

    /// These sources read only their listed globals (bd-9vouw.303,
    /// bd-9vouw.538), and with all of them declared by the program they read
    /// them through `globalThis`: no other ambient name, no intrinsic but the
    /// one that gives an error its code, no HostCall.
    #[test]
    fn plain_sources_read_only_their_globals() {
        for (module, globals, intrinsics) in [
            (PureModule::Vm, &VM_GLOBALS[..], &[NODE_ERROR_INTRINSIC][..]),
            (PureModule::Tty, &TTY_GLOBALS[..], &[NODE_ERROR_INTRINSIC]),
            (PureModule::Punycode, &PUNYCODE_GLOBALS[..], &[]),
        ] {
            let expected: BTreeSet<String> = globals.iter().map(|name| name.to_string()).collect();
            let free = free_names(&mut parse_module_source(module).expect("parses"));
            assert_eq!(free, expected);
            let protected = free_names(&mut module_source(&expected, module).expect("builds"));
            let mut read = BTreeSet::from(["globalThis".to_string()]);
            read.extend(intrinsics.iter().map(|name| name.to_string()));
            assert_eq!(protected, read);
        }
    }

    /// Public Buffer loads enter one authenticated retained factory. Its
    /// private binary operations are lexically supplied native references;
    /// remaining ambient dependencies retain their normal realm lookup.
    #[test]
    fn buffer_source_reads_only_its_globals() {
        let names: BTreeSet<String> = BUFFER_GLOBALS.iter().map(|name| name.to_string()).collect();
        let mut expected = names.clone();
        expected.extend(BUFFER_PLACEHOLDERS.iter().map(|(name, _)| name.to_string()));
        expected.insert("arguments".to_string());
        expected.insert("__franken_buffer_primordials".to_string());
        expected.insert("__franken_node_major".to_string());
        let free = free_names(&mut parse_module_source(PureModule::Buffer).expect("parses"));
        assert_eq!(free, expected);
        let public = free_names(&mut module_source(&names, PureModule::Buffer).expect("builds"));
        assert_eq!(public, BTreeSet::from(["%NativeBufferModule".to_string()]));
        let protected = free_names(
            &mut module_source_with_runtime_sources(&names, PureModule::Buffer, true)
                .expect("builds"),
        );
        assert_eq!(
            protected,
            BTreeSet::from([
                "globalThis".to_string(),
                "arguments".to_string(),
                "%NativeBufferPlatform".to_string(),
                "%NodeBuiltinMajor".to_string(),
                NODE_ERROR_INTRINSIC.to_string(),
                "%NativeBufferConstructor".to_string(),
                "%NativeBlobConstructor".to_string(),
                "%NativeBinaryPrimordials".to_string(),
                "%BufferResolveObjectUrl".to_string(),
            ])
        );
    }

    #[test]
    fn binary_files_only_bind_web_streams_for_an_explicit_import() {
        for (source, expected) in [
            (
                "const {File, Blob}=require('buffer'); new File(['x'],'x').stream();",
                1,
            ),
            (
                "const b=require('node:buffer'); const w=require('stream/web'); b.Blob===Blob;",
                2,
            ),
            (
                "function unused(){return require('buffer').File;} require('node:stream/web');",
                2,
            ),
        ] {
            let tree = CanonicalEs2020Parser
                .parse_with_options(
                    ParserSource {
                        label: "binary-files.js".into(),
                        text: source.into(),
                    },
                    ParseGoal::Script,
                    &ParserOptions::default(),
                )
                .expect("program parses");
            let rewritten = rewrite_util_requires(&tree)
                .unwrap()
                .expect("shared modules");
            let declarations: Vec<_> = rewritten
                .body
                .iter()
                .filter(|statement| is_module_declaration(statement))
                .collect();
            assert_eq!(declarations.len(), expected, "{source}");
            assert!(rewrite_util_requires(&rewritten).unwrap().is_none());
        }
        assert_eq!(intrinsic_capability("__franken_buffer_web_streams"), None);
        assert_eq!(
            intrinsic_capability("__franken_web_binary_primordials"),
            None
        );
        assert_eq!(intrinsic_capability(WEB_STREAMS_BINDING), None);
    }

    /// STREAM_SOURCE reads only STREAM_GLOBALS, its placeholders and
    /// `arguments` (bd-305gi.1); its next-tick intrinsic is the
    /// process.nextTick queue's HostCall.
    #[test]
    fn stream_source_reads_only_its_globals() {
        let mut expected: BTreeSet<String> =
            STREAM_GLOBALS.iter().map(|name| name.to_string()).collect();
        expected.extend(STREAM_PLACEHOLDERS.iter().map(|(name, _)| name.to_string()));
        expected.insert("__franken_node_major".into());
        expected.extend(
            [
                "%ForAwaitAsyncIterator",
                "%ForAwaitCall",
                "%ForAwaitIterator",
                "%ForAwaitTypeError",
            ]
            .into_iter()
            .map(str::to_string),
        );
        expected.insert("arguments".to_string());
        let free = free_names(&mut parse_module_source(PureModule::Stream).expect("parses"));
        assert_eq!(free, expected);
        assert_eq!(
            intrinsic_capability("%StreamNextTick"),
            Some("builtin:ProcessNextTick")
        );
        assert_eq!(
            intrinsic_capability("%StreamPreserveChunks"),
            Some("builtin:StreamPreserveChunks")
        );
        assert_eq!(
            intrinsic_capability("__franken_stream_preserve_chunks"),
            None
        );
        assert_eq!(
            intrinsic_capability("%StreamDeferIdleEof"),
            Some("builtin:StreamDeferIdleEof")
        );
        assert_eq!(
            intrinsic_capability("__franken_stream_defer_idle_eof"),
            None
        );
        assert_eq!(
            intrinsic_capability("%StreamReadPrefix"),
            Some("builtin:StreamReadPrefix")
        );
        assert_eq!(intrinsic_capability("__franken_stream_read_prefix"), None);
        assert_eq!(
            intrinsic_capability("%StreamTextTail"),
            Some("builtin:StringPrototypeSlice")
        );
        assert_eq!(intrinsic_capability("__franken_stream_text_tail"), None);
        assert_eq!(
            intrinsic_capability("%StreamPlainTextSlice"),
            Some("builtin:StreamPlainTextSlice")
        );
        assert_eq!(
            intrinsic_capability("__franken_stream_plain_text_slice"),
            None
        );
    }
}

#[cfg(test)]
mod events_tests {
    use super::*;

    fn parse(source: &str, goal: ParseGoal) -> SyntaxTree {
        CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "events-rewrite.js".into(),
                    text: source.into(),
                },
                goal,
                &ParserOptions::default(),
            )
            .expect("test source parses")
    }

    #[test]
    fn only_literal_unshadowed_builtin_calls_are_materialized() {
        for source in [
            "function f(require) { return require('events'); }",
            "{ const require = f; require('events'); }",
            "try { throw f; } catch (require) { require('events'); }",
            "for (let require = f; test; update) require('events');",
            "for (const require of values) require('events');",
            "for (const require in values) require('events');",
            "const C = class require { method() { return require('events'); } };",
            "with (scope) { require('events'); }",
            "const name = 'events'; require(name);",
            "require('events/unknown');",
            "const value = require; value('events');",
        ] {
            let tree = parse(source, ParseGoal::Script);
            assert!(
                rewrite_util_requires(&tree).expect(source).is_none(),
                "{source}"
            );
        }
        let tree = parse(
            "import require from 'other'; require('events');",
            ParseGoal::Module,
        );
        assert!(
            rewrite_util_requires(&tree)
                .expect("import binding")
                .is_none()
        );
    }

    #[test]
    fn querystring_rewrite_preserves_shadowed_require_and_dynamic_authority_bd_305gi() {
        for source in [
            "function f(require) { return require('querystring'); }",
            "{ const require = f; require('node:querystring'); }",
            "try { throw f; } catch (require) { require('querystring'); }",
            "for (const require of values) require('querystring');",
            "const name = 'querystring'; require(name);",
            "require('querystring/unknown');",
            "const load = require; load('querystring');",
        ] {
            let tree = parse(source, ParseGoal::Script);
            assert!(
                rewrite_util_requires(&tree).expect(source).is_none(),
                "{source}"
            );
        }
        let tree = parse(
            "const qs = require('querystring'); function nested() { return require('node:querystring'); }",
            ParseGoal::Script,
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrite")
            .expect("literal querystring requests");
        assert_eq!(rewritten.body.len(), tree.body.len() + 1);
        assert!(is_module_declaration(&rewritten.body[0]));
        assert!(
            rewrite_util_requires(&rewritten)
                .expect("second pass")
                .is_none()
        );
        assert_eq!(
            super::tests::free_names(
                &mut module_source(&BTreeSet::new(), PureModule::Querystring)
                    .expect("factory expression"),
            ),
            BTreeSet::from(["%QuerystringModule".to_string()])
        );
        assert_eq!(intrinsic_capability("__franken_querystring_module"), None);
        assert_eq!(
            intrinsic_capability("%QuerystringModule"),
            Some("builtin:QuerystringModule")
        );
    }

    /// Direct destructures share the complete module even when all uses fit
    /// the former facade. Shadowing a constructor does not shadow `require`.
    #[test]
    fn direct_stream_declarations_use_the_shared_module_with_local_constructor_shadows() {
        for source in [
            "const { Readable } = require('stream'); Readable.from(['a']);",
            "const { Writable, PassThrough: P } = require('stream'); new Writable({}); new P();",
            "const { pipeline, Transform } = require('stream'); pipeline(a, new Transform({}), done);",
            "const { Writable } = require('stream'); new Writable({}); \
             function f(Writable) { return new Writable(); }",
            "const { Writable } = require('stream'); new Writable({}); \
             function f() { const Writable = g(); return new Writable(); }",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree)
                .expect(source)
                .expect("direct CJS stream module");
            assert_eq!(
                rewritten
                    .body
                    .iter()
                    .filter(|statement| is_module_declaration(statement))
                    .count(),
                3,
                "{source}"
            );
            if matches!(tree.body.last(), Some(Statement::FunctionDeclaration(_))) {
                assert_eq!(rewritten.body.last(), tree.body.last(), "{source}");
            }
        }
    }

    #[test]
    fn mixed_stream_forms_share_the_module_initializer_bd_305gi_2() {
        for (direct, namespace) in [("stream", "node:stream"), ("node:stream", "stream")] {
            let source = format!(
                "const {{ Readable, Writable }} = require('{direct}'); \
                 new Readable({{ read() {{}} }}); new Writable({{ write(c, e, cb) {{ cb(); }} }}); \
                 const stream = require('{namespace}');"
            );
            let tree = parse(&source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree)
                .expect("rewrite")
                .expect("stream module");
            let initializers: Vec<_> = rewritten
                .body
                .iter()
                .filter_map(|statement| {
                    let Statement::VariableDeclaration(declaration) = statement else {
                        return None;
                    };
                    let [declarator] = declaration.declarations.as_slice() else {
                        return None;
                    };
                    (!is_module_declaration(statement)).then_some(declarator.initializer.as_ref())
                })
                .collect();
            assert_eq!(initializers.len(), 2);
            for initializer in initializers {
                assert!(
                    matches!(initializer,
                    Some(Expression::Call { callee, arguments, .. })
                        if arguments.is_empty() && matches!(callee.as_ref(),
                            Expression::Identifier(name) if name == STREAM_MODULE_BINDING)),
                    "both CJS forms must load the same module: {source}"
                );
            }
            assert!(
                rewrite_util_requires(&rewritten)
                    .expect("idempotent")
                    .is_none()
            );
        }
    }

    #[test]
    fn standalone_stream_destructures_load_the_shared_module_bd_305gi_2() {
        for source in [
            "const { Readable } = require('stream'); Readable.from([Promise.resolve(1)]);",
            "const { Readable: R } = require('node:stream'); R.from(source);",
            "const { Writable, PassThrough, Transform } = require('stream'); new Writable(); new PassThrough(); new Transform();",
            "const { pipeline, promises } = require('node:stream'); pipeline(a, b, done); promises.pipeline(a, b);",
        ] {
            let rewritten = rewrite_util_requires(&parse(source, ParseGoal::Script))
                .expect("rewrite")
                .expect("every free stream require loads the module");
            let declarator = rewritten
                .body
                .iter()
                .find_map(|statement| match statement {
                    Statement::VariableDeclaration(declaration)
                        if !is_module_declaration(statement) =>
                    {
                        declaration.declarations.first()
                    }
                    _ => None,
                })
                .expect("source destructure");
            assert!(
                matches!(declarator.initializer.as_ref(),
                    Some(Expression::Call { callee, arguments, .. })
                        if arguments.is_empty() && matches!(callee.as_ref(),
                            Expression::Identifier(name) if name == STREAM_MODULE_BINDING)),
                "the destructure must invoke the shared deferred loader: {source}"
            );
            assert_eq!(
                rewritten
                    .body
                    .iter()
                    .filter(|statement| is_module_declaration(statement))
                    .count(),
                3,
                "one events, decoder and stream factory: {source}"
            );
            assert!(
                rewrite_util_requires(&rewritten)
                    .expect("idempotent")
                    .is_none()
            );
        }
    }

    #[test]
    fn shadowed_stream_require_stays_local_beside_the_shared_outer_module_bd_305gi_2() {
        let tree = parse(
            "const { Readable } = require('stream'); Readable.from(['a']); \
             function local(require) { return require('node:stream'); }",
            ParseGoal::Script,
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrite")
            .expect("outer stream module");
        assert_eq!(
            rewritten.body.last(),
            tree.body.last(),
            "the function parameter keeps its require call unchanged"
        );
        assert_eq!(
            rewritten
                .body
                .iter()
                .filter(|statement| is_module_declaration(statement))
                .count(),
            3
        );
    }

    #[test]
    fn mixed_stream_reroute_shares_its_events_dependency_bd_305gi_2() {
        let tree = parse(
            "const { EventEmitter } = require('events'); new EventEmitter(); \
             const { Readable } = require('stream'); Readable.from(['a']); \
             const stream = require('node:stream');",
            ParseGoal::Script,
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrite")
            .expect("stream module");
        let module_bindings: Vec<_> = rewritten
            .body
            .iter()
            .filter(|statement| is_module_declaration(statement))
            .map(|statement| {
                let Statement::VariableDeclaration(declaration) = statement else {
                    panic!("module declaration");
                };
                let BindingPattern::Identifier(name) = &declaration.declarations[0].pattern else {
                    panic!("private module binding");
                };
                name.as_str()
            })
            .collect();
        assert_eq!(
            module_bindings,
            [
                EVENTS_MODULE_BINDING,
                STRING_DECODER_MODULE_BINDING,
                STREAM_MODULE_BINDING
            ]
        );
        // Stream depends on the same mutable Events constructor exported to
        // the user. Leaving the original Events require on the finite facade
        // would split constructor settings and bypass the shared loader.
        for (local, loader) in [
            ("EventEmitter", EVENTS_MODULE_BINDING),
            ("Readable", STREAM_MODULE_BINDING),
            ("stream", STREAM_MODULE_BINDING),
        ] {
            let initializer = rewritten
                .body
                .iter()
                .find_map(|statement| {
                    let Statement::VariableDeclaration(declaration) = statement else {
                        return None;
                    };
                    declaration
                        .declarations
                        .iter()
                        .find(|declarator| declarator.pattern.binding_names().contains(&local))
                        .and_then(|declarator| declarator.initializer.as_ref())
                })
                .expect("user import initializer");
            assert!(
                matches!(initializer,
                Expression::Call { callee, arguments, .. }
                    if arguments.is_empty()
                        && matches!(callee.as_ref(), Expression::Identifier(name) if name == loader)),
                "{local} must use the shared {loader}"
            );
        }
        assert!(rewrite_util_requires(&rewritten).unwrap().is_none());
    }

    /// Every other `require('stream')` gets the module, declared after the
    /// events and string_decoder modules it reads; a second pass changes
    /// nothing (bd-305gi.1).
    #[test]
    fn unclaimed_stream_requires_get_the_module_after_its_dependencies() {
        for source in [
            "const stream = require('stream'); stream.Readable;",
            "const { Readable } = require('stream'); Readable.from(['a']); class X extends Readable {}",
            "const { Duplex } = require('node:stream'); new Duplex();",
            "let { Readable } = require('stream'); new Readable();",
            "const { Transform } = require('stream'); function f() { return new Transform({}); }",
            "function f() { return require('stream').Transform; }",
            "const { pipeline } = require('stream/promises');",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree).expect(source).expect(source);
            let declared: Vec<&str> = rewritten
                .body
                .iter()
                .filter(|statement| is_module_declaration(statement))
                .filter_map(|statement| match statement {
                    Statement::VariableDeclaration(declaration) => {
                        match declaration.declarations.as_slice() {
                            [
                                VariableDeclarator {
                                    pattern: BindingPattern::Identifier(name),
                                    ..
                                },
                            ] => Some(name.as_str()),
                            _ => None,
                        }
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(
                declared,
                [
                    EVENTS_MODULE_BINDING,
                    STRING_DECODER_MODULE_BINDING,
                    STREAM_MODULE_BINDING
                ],
                "{source}"
            );
            assert!(
                rewrite_util_requires(&rewritten)
                    .expect("second pass")
                    .is_none(),
                "{source}"
            );
        }
    }

    #[test]
    fn mixed_modules_have_one_private_declaration_each_and_rewrite_is_idempotent() {
        let tree = parse(
            "const E = require('events'); const other = require('node:events'); \
             function nested() { return require('events'); } \
             const util = require('util'); const types = require('util/types');",
            ParseGoal::Script,
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrites")
            .expect("modules used");
        assert_eq!(rewritten.body.len(), tree.body.len() + 2);
        assert_eq!(
            rewritten
                .body
                .iter()
                .filter(|s| is_module_declaration(s))
                .count(),
            2
        );
        assert!(
            rewrite_util_requires(&rewritten)
                .expect("second pass")
                .is_none()
        );
    }

    #[test]
    fn finite_events_facade_keeps_original_require_initializers_for_legacy_lowering() {
        for source in [
            "const EventEmitter = require('events'); new EventEmitter();",
            "const EventEmitter = require('events').EventEmitter; new EventEmitter();",
            "const { EventEmitter } = require('node:events'); new EventEmitter();",
            "const events = require('events'); events.captureRejections;",
        ] {
            let tree = parse(source, ParseGoal::Script);
            assert!(
                rewrite_util_requires(&tree)
                    .expect("finite events handoff")
                    .is_none(),
                "direct events lowering must receive the untouched AST: {source}"
            );
        }
    }

    #[test]
    fn observable_or_unsupported_events_uses_still_materialize_the_module() {
        for source in [
            "const events = require('events'); console.log(events);",
            "const { EventEmitter, getEventListeners } = require('events'); console.log(getEventListeners); new EventEmitter();",
            "const events = require('events'); events[method](emitter);",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree)
                .expect("full events fallback")
                .expect("observable events module");
            assert!(
                rewritten.body.iter().any(|statement| {
                    matches!(statement,
                        Statement::VariableDeclaration(declaration)
                            if matches!(declaration.declarations.as_slice(),
                                [VariableDeclarator {
                                    pattern: BindingPattern::Identifier(name),
                                    ..
                                }] if name == EVENTS_MODULE_BINDING))
                }),
                "full events module must remain for {source}"
            );
        }
    }

    #[test]
    fn one_direct_events_use_cannot_elide_other_uses_or_mutable_bindings() {
        for source in [
            "const events = require('events'); events.once(emitter, 'ready'); new events.EventEmitter();",
            "const E = require('node:events'); const emitter = new E(); E.once(emitter, 'ready');",
            "const { once } = require('events'); once(emitter, 'ready'); const saved = once;",
            "const events = require('events'); events.once(emitter, 'ready'); events.captureRejections = true;",
            "let events = require('events'); events = local; events.once(emitter, 'ready');",
            "let { once } = require('events'); once = local; once(emitter, 'ready');",
            "once(emitter, 'ready'); const { once } = require('events');",
            "read(); const events = require('events'); function read() { return events.captureRejections; }",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let original = tree.clone();
            let rewritten = rewrite_util_requires(&tree)
                .expect("events alias rewrite")
                .expect("ordinary values must be materialized");
            assert_eq!(tree, original, "the source AST must remain unchanged");
            assert_eq!(
                rewritten
                    .body
                    .iter()
                    .filter(|s| is_module_declaration(s))
                    .count(),
                1,
                "one shared Events loader: {source}"
            );
            assert!(
                !rewritten
                    .body
                    .iter()
                    .any(|statement| BUILTIN_REQUIRE_SEARCH.in_statement(statement)),
                "no guest alias may remain on the eliding facade path: {source}"
            );
            assert!(rewrite_util_requires(&rewritten).unwrap().is_none());
        }
    }

    #[test]
    fn every_once_call_uses_the_observable_first_class_helper() {
        for source in [
            "const { once } = require('events'); once(emitter, 'ready');",
            "const { EventEmitter: E, once: wait } = require('node:events'); new E(); wait(emitter, 'ready');",
            "const events = require('events'); events.once(emitter, 'ready');",
            "const { once } = require('events'); function wait(value = once(emitter, 'ready')) { return value; }",
            "const events = require('events'); const wait = (value = events.once(emitter, 'ready')) => value;",
            "const { once } = require('events'); once(emitter, 'ready', options);",
            "const events = require('node:events'); events.once(emitter, 'ready', null);",
            "const { once } = require('events'); once(...[emitter, 'ready']);",
            "const events = require('events'); events.once(emitter, ...['ready']);",
            "const { once } = require('events'); once(emitter);",
            "const events = require('events'); events.once();",
            "const { once } = require('events'); function wait(value = once(emitter, 'ready', options)) { return value; }",
            "const events = require('events'); const wait = (value = events.once(emitter, 'ready', options)) => value;",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree)
                .expect("once argument rewrite")
                .expect(
                    "every once call needs observable listener registration and async adoption",
                );
            assert_eq!(
                rewritten
                    .body
                    .iter()
                    .filter(|statement| is_module_declaration(statement))
                    .count(),
                1,
                "one shared Events loader must serve the helper: {source}"
            );
            assert!(
                !rewritten
                    .body
                    .iter()
                    .any(|statement| BUILTIN_REQUIRE_SEARCH.in_statement(statement)),
                "once must use ordinary call/async validation semantics: {source}"
            );
            assert!(rewrite_util_requires(&rewritten).unwrap().is_none());
        }
    }

    #[test]
    fn materialized_events_rewrites_every_other_finite_events_alias() {
        for source in [
            "const E = require('events'); const events = require('node:events'); \
             function load() { return require('events'); } \
             load().defaultMaxListeners = 23; E.defaultMaxListeners; events.captureRejections;",
            "const { once } = require('events'); once(emitter, 'ready'); \
             const events = require('events'); events.once = replacement;",
            "const E = require('events'); E.defaultMaxListeners; \
             const stream = require('stream'); stream.Readable;",
            "const E = require('events'); new E(); \
             const readline = require('readline'); readline.createInterface(input);",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree)
                .expect("mixed events rewrite")
                .expect("first-class module");
            assert!(
                !rewritten
                    .body
                    .iter()
                    .any(|statement| BUILTIN_REQUIRE_SEARCH.in_statement(statement)),
                "every Events alias must read shared mutable exports: {source}"
            );
            assert!(rewrite_util_requires(&rewritten).unwrap().is_none());
        }
    }

    #[test]
    fn finite_events_handoff_ignores_lexically_shadowed_uses() {
        for source in [
            "const events = require('events'); events.captureRejections; \
             function local(events) { return events.arbitrary; }",
            "const E = require('events'); new E(); \
             { const E = local; consume(E); }",
            "const E = require('events'); new E(); \
             function local(require) { return require('events'); }",
        ] {
            let tree = parse(source, ParseGoal::Script);
            assert!(
                rewrite_util_requires(&tree).unwrap().is_none(),
                "local bindings must not be mistaken for builtin aliases: {source}"
            );
        }
    }

    #[test]
    fn observable_once_rewrite_preserves_shadowed_require_and_helper_values() {
        for source in [
            "const { once } = require('events'); once(emitter, 'ready'); \
             { const once = local; consume(once); }",
            "const events = require('events'); events.once(emitter, 'ready'); \
             function local(events) { return events.once(emitter, 'local'); }",
            "const { once } = require('events'); once(emitter, 'ready'); \
             function local(require) { return require('events').once; }",
        ] {
            let tree = parse(source, ParseGoal::Script);
            let rewritten = rewrite_util_requires(&tree)
                .unwrap()
                .expect("observable once");
            assert_eq!(rewritten.body.last(), tree.body.last(), "{source}");
            assert!(
                rewrite_util_requires(&rewritten).unwrap().is_none(),
                "{source}"
            );
        }
    }

    #[test]
    fn dynamic_observers_cannot_keep_events_settings_on_the_finite_path() {
        for observer in [
            "eval(\"require('events').captureRejections = true\");",
            "Function(\"require('events').captureRejections = true\")();",
            "globalThis.require('events').captureRejections = true;",
            "module.require('events').captureRejections = true;",
            "process.getBuiltinModule('events').captureRejections = true;",
            "this.require('events').captureRejections = true;",
            "const C = (() => {}).constructor; C(source)();",
            "const { constructor: C } = function () {}; C(source)();",
            "const key = 'constructor'; const { [key]: C } = function () {}; C(source)();",
            "function eval(x) { return x; } eval('local');",
        ] {
            let source =
                format!("const events = require('events'); {observer} events.captureRejections;");
            let tree = parse(&source, ParseGoal::Script);
            assert!(
                facade_claimed_events_declarators(&tree.body).is_empty(),
                "{observer}"
            );
            let rewritten = rewrite_util_requires(&tree)
                .unwrap()
                .expect("real events value");
            assert!(is_module_declaration(&rewritten.body[0]), "{observer}");
            // Calls that can observe exports, including a source-owned eval,
            // must remain in place; the fallback only changes the require.
            assert!(rewritten.body.ends_with(&tree.body[1..]), "{observer}");
            assert_eq!(tree, parse(&source, ParseGoal::Script));
        }
    }

    #[test]
    fn event_intrinsics_are_builtin_capabilities_not_filesystem_authority() {
        for (_, intrinsic) in EVENTS_PLACEHOLDERS {
            assert!(
                intrinsic_capability(intrinsic)
                    .expect("intrinsic")
                    .starts_with("builtin:")
            );
        }
        assert_eq!(intrinsic_capability("__franken_events_once"), None);
        assert_eq!(
            intrinsic_capability("__franken_events_add_abort_listener"),
            None
        );
        assert_eq!(
            intrinsic_capability("__franken_events_deliver_preaborted"),
            None
        );
        assert_eq!(intrinsic_capability("require"), None);
    }

    #[test]
    fn events_source_parses_with_every_used_global_shadowed() {
        let mut expected: BTreeSet<String> =
            EVENTS_GLOBALS.iter().map(|name| name.to_string()).collect();
        expected.extend(EVENTS_PLACEHOLDERS.iter().map(|(name, _)| name.to_string()));
        expected.insert("__franken_node_major".to_string());
        // setMaxListeners reads its own `arguments` (bd-9vouw.438).
        expected.insert("arguments".to_string());
        let free = super::tests::free_names(
            &mut parse_module_source(PureModule::Events).expect("events source parses"),
        );
        assert_eq!(free, expected, "all ambient names must be declared");
        let globals = EVENTS_GLOBALS.iter().map(|name| name.to_string()).collect();
        let protected = super::tests::free_names(
            &mut module_source(&globals, PureModule::Events).expect("protected module source"),
        );
        let mut expected: BTreeSet<String> = EVENTS_PLACEHOLDERS
            .iter()
            .map(|(_, name)| name.to_string())
            .collect();
        expected.insert("%NodeBuiltinMajor".to_string());
        expected.insert(NODE_ERROR_INTRINSIC.to_string());
        expected.insert("globalThis".to_string());
        expected.insert("arguments".to_string());
        assert_eq!(protected, expected);
    }
}

#[cfg(test)]
mod assert_tests {
    use super::*;

    fn parse(source: &str) -> SyntaxTree {
        CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "assert-rewrite.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("test source parses")
    }

    #[test]
    fn assert_dependency_is_initialized_before_all_aliases() {
        let tree = parse(
            "const a = require('assert'); const b = require('node:assert/strict'); \
             const u = require('util'); function f() { return require('assert/strict'); }",
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrites")
            .expect("assert used");
        assert_eq!(rewritten.body.len(), tree.body.len() + 2);
        for (statement, expected) in rewritten
            .body
            .iter()
            .zip([MODULE_BINDING, ASSERT_MODULE_BINDING])
        {
            let Statement::VariableDeclaration(declaration) = statement else {
                panic!("expected private module declaration");
            };
            assert_eq!(
                declaration.declarations[0].pattern,
                BindingPattern::Identifier(expected.to_string())
            );
        }
        assert!(
            rewrite_util_requires(&rewritten)
                .expect("idempotent")
                .is_none()
        );
    }

    #[test]
    fn assert_requires_preserve_guest_bindings_and_authority_checks() {
        for source in [
            "function f(require) { return require('assert'); }",
            "{ let require = f; require('assert/strict'); }",
            "for (let require of values) require('node:assert');",
            "with (scope) require('assert');",
            "const name = 'assert'; require(name);",
            "require('assert/unknown');",
        ] {
            assert!(
                rewrite_util_requires(&parse(source))
                    .expect("rewrite")
                    .is_none(),
                "{source}"
            );
        }
        assert_eq!(intrinsic_capability("__franken_assert_util"), None);
        assert_eq!(intrinsic_capability(MODULE_BINDING), None);
    }

    #[test]
    fn assert_source_parses_and_protects_every_free_global() {
        let free = super::tests::free_names(
            &mut parse_module_source(PureModule::Assert).expect("shipped assert source parses"),
        );
        let mut expected: BTreeSet<String> =
            ASSERT_GLOBALS.iter().map(|name| name.to_string()).collect();
        expected.extend(
            [
                "__franken_assert_call_expression",
                "__franken_assert_line_diff",
                "__franken_assert_util",
                "__franken_node_major",
                "__franken_util_type_tag",
                "arguments",
            ]
            .map(str::to_string),
        );
        assert_eq!(free, expected);
        let names = ASSERT_GLOBALS.iter().map(|name| name.to_string()).collect();
        let protected = super::tests::free_names(
            &mut module_source(&names, PureModule::Assert).expect("protected assert source"),
        );
        assert_eq!(
            protected,
            [
                MODULE_BINDING,
                "%AssertCallExpression",
                "%AssertLineDiff",
                "%NodeBuiltinMajor",
                NODE_ERROR_INTRINSIC,
                TYPE_TAG_INTRINSIC,
                "globalThis",
                "arguments"
            ]
            .into_iter()
            .map(str::to_string)
            .collect()
        );
    }
}

#[cfg(test)]
mod timers_tests {
    use super::*;

    fn parse(source: &str) -> SyntaxTree {
        CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "timers-rewrite.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("source parses")
    }

    #[test]
    fn timer_aliases_share_one_private_module_and_do_not_schedule_at_load() {
        let tree = parse(
            "require('timers'); require('node:timers/promises'); require('timers/promises');",
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrite")
            .expect("timer module");
        assert_eq!(rewritten.body.len(), tree.body.len() + 1);
        assert!(is_module_declaration(&rewritten.body[0]));
        assert!(
            rewrite_util_requires(&rewritten)
                .expect("idempotent")
                .is_none()
        );
    }

    #[test]
    fn timer_requires_preserve_source_bindings_and_nonliteral_loading() {
        for source in [
            "function f(require) { return require('timers'); }",
            "{ let require = f; require('timers/promises'); }",
            "for (let require of values) require('node:timers');",
            "with (scope) require('timers');",
            "const name = 'timers'; require(name);",
            "require('timers/unknown');",
        ] {
            assert!(
                rewrite_util_requires(&parse(source))
                    .expect("rewrite")
                    .is_none(),
                "{source}"
            );
        }
        assert_eq!(intrinsic_capability("__franken_timers_timeout"), None);
        for (_, intrinsic) in TIMERS_PLACEHOLDERS {
            let capability = format!("builtin:{}", &intrinsic[1..]);
            assert_eq!(intrinsic_capability(intrinsic), Some(capability.as_str()));
        }
    }

    #[test]
    fn timer_source_protects_every_realm_global_it_reads() {
        let free = super::tests::free_names(
            &mut parse_module_source(PureModule::Timers).expect("timer source parses"),
        );
        let mut expected: BTreeSet<String> =
            TIMERS_GLOBALS.iter().map(|name| name.to_string()).collect();
        expected.extend(TIMERS_PLACEHOLDERS.iter().map(|(name, _)| name.to_string()));
        expected.insert("arguments".to_string());
        assert_eq!(free, expected);
        let names = TIMERS_GLOBALS.iter().map(|name| name.to_string()).collect();
        let protected = super::tests::free_names(
            &mut module_source(&names, PureModule::Timers).expect("protected source"),
        );
        let mut expected: BTreeSet<String> = TIMERS_PLACEHOLDERS
            .iter()
            .map(|(_, name)| name.to_string())
            .collect();
        expected.extend(["globalThis", "arguments", NODE_ERROR_INTRINSIC].map(str::to_string));
        assert_eq!(protected, expected);
    }
}

#[cfg(test)]
mod string_decoder_tests {
    use super::*;

    fn parse(source: &str, goal: ParseGoal) -> SyntaxTree {
        CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "string-decoder-rewrite.js".into(),
                    text: source.into(),
                },
                goal,
                &ParserOptions::default(),
            )
            .expect("test source parses")
    }

    #[test]
    fn decoder_literals_share_one_private_module_without_loading_authority() {
        let tree = parse(
            "const a = require('string_decoder'); require('node:string_decoder'); \
             function nested() { return require('string_decoder'); }",
            ParseGoal::Script,
        );
        let rewritten = rewrite_util_requires(&tree)
            .expect("rewrite")
            .expect("decoder used");
        assert_eq!(rewritten.body.len(), tree.body.len() + 1);
        assert!(is_module_declaration(&rewritten.body[0]));
        assert!(
            rewrite_util_requires(&rewritten)
                .expect("idempotent")
                .is_none()
        );
    }

    #[test]
    fn decoder_requires_preserve_shadowing_and_nonliteral_loading() {
        for source in [
            "function f(require) { return require('string_decoder'); }",
            "{ let require = f; require('string_decoder'); }",
            "for (const require of values) require('node:string_decoder');",
            "with (scope) require('string_decoder');",
            "const name = 'string_decoder'; require(name);",
            "require('string_decoder/unknown');",
        ] {
            assert!(
                rewrite_util_requires(&parse(source, ParseGoal::Script))
                    .expect("rewrite")
                    .is_none(),
                "{source}"
            );
        }
        let tree = parse(
            "import require from 'other'; require('string_decoder');",
            ParseGoal::Module,
        );
        assert!(
            rewrite_util_requires(&tree)
                .expect("import shadow")
                .is_none()
        );
    }

    #[test]
    fn decoder_source_parses_and_protects_all_native_dependencies() {
        let free = super::tests::free_names(
            &mut parse_module_source(PureModule::StringDecoder).expect("shipped source parses"),
        );
        let names: BTreeSet<String> = STRING_DECODER_GLOBALS
            .iter()
            .map(|name| name.to_string())
            .collect();
        assert_eq!(free, names);
        let protected = super::tests::free_names(
            &mut module_source(&names, PureModule::StringDecoder).expect("protected decoder"),
        );
        assert_eq!(
            protected,
            ["globalThis", NODE_ERROR_INTRINSIC]
                .map(str::to_string)
                .into_iter()
                .collect()
        );
    }
}

#[cfg(test)]
mod web_stream_tests {
    use super::*;

    fn parse(source: &str) -> SyntaxTree {
        CanonicalEs2020Parser
            .parse_with_options(
                ParserSource {
                    label: "web-streams.js".into(),
                    text: source.into(),
                },
                ParseGoal::Script,
                &ParserOptions::default(),
            )
            .expect("web stream program parses")
    }

    #[test]
    fn web_stream_literals_share_one_deferred_module_without_io_dependencies() {
        let tree = parse(
            "const a = require('stream/web'); const b = require('node:stream/web'); \
             function later() { return require('stream/web'); }",
        );
        let rewritten = rewrite_util_requires(&tree).unwrap().expect("web module");
        assert_eq!(rewritten.body.len(), tree.body.len() + 1);
        assert!(is_module_declaration(&rewritten.body[0]));
        assert!(rewrite_util_requires(&rewritten).unwrap().is_none());
        assert_eq!(intrinsic_capability(WEB_STREAMS_BINDING), None);
    }

    #[test]
    fn web_stream_shadowed_and_dynamic_requires_keep_their_loader_authority() {
        for source in [
            "function f(require) { return require('stream/web'); }",
            "{ const require = loader; require('node:stream/web'); }",
            "for (const require of loaders) require('stream/web');",
            "with (loader) require('stream/web');",
            "const name = 'stream/web'; require(name);",
            "require('stream/web/unknown');",
        ] {
            assert!(
                rewrite_util_requires(&parse(source)).unwrap().is_none(),
                "{source}"
            );
        }
    }

    #[test]
    fn web_stream_source_has_only_declared_realm_dependencies() {
        let names: BTreeSet<String> = WEB_STREAMS_GLOBALS.iter().map(|s| (*s).into()).collect();
        let mut source = parse_module_source(PureModule::WebStreams).expect("native parser");
        let mut expected = names.clone();
        expected.insert("__franken_node_major".into());
        expected.insert("__franken_web_binary_primordials".into());
        assert_eq!(super::tests::free_names(&mut source), expected);
        let mut protected =
            module_source_with_runtime_sources(&names, PureModule::WebStreams, true).unwrap();
        assert_eq!(
            super::tests::free_names(&mut protected),
            BTreeSet::from([
                "globalThis".to_string(),
                "%NodeBuiltinMajor".to_string(),
                "%NativeBinaryPrimordials".to_string(),
            ]),
        );
        assert_eq!(parse_module_source(PureModule::WebStreams).unwrap(), source);
        let mut public = module_source(&names, PureModule::WebStreams).unwrap();
        assert_eq!(
            super::tests::free_names(&mut public),
            BTreeSet::from(["%NativeWebStreamsModule".to_string()]),
            "ordinary loads enter the authority-checked canonical provider"
        );
    }
}
