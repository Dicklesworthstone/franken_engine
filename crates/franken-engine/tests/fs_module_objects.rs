//! First-class fs methods must traverse the real, capability-gated host seam.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, LabFixtureExecutionOrchestratorExt, OrchestratorConfig,
};
use frankenengine_engine::runtime_config::{NodeBuiltinTarget, RuntimeConfig};
use frankenengine_extension_host::host_io::{
    HostIoRecorder, InMemoryHostIoTranscript, SandboxedHostIo,
};

fn run(source: &str, root: &Path, filesystem_caps: &[&str]) -> Result<Vec<String>, String> {
    let mut capabilities = vec!["vm_dispatch", "heap_allocate", "builtin", "console"];
    capabilities.extend_from_slice(filesystem_caps);
    run_granting(source, root, &capabilities)
}

/// Runs `source` holding exactly `capabilities`.
fn run_granting(source: &str, root: &Path, capabilities: &[&str]) -> Result<Vec<String>, String> {
    run_granting_with_effect_count(source, root, capabilities).map(|(output, _)| output)
}

fn run_granting_with_effect_count(
    source: &str,
    root: &Path,
    capabilities: &[&str],
) -> Result<(Vec<String>, usize), String> {
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    run_on(&mut orchestrator, source, root, capabilities)
}

fn run_on(
    orchestrator: &mut ExecutionOrchestrator,
    source: &str,
    root: &Path,
    capabilities: &[&str],
) -> Result<(Vec<String>, usize), String> {
    let provider = Arc::new(SandboxedHostIo::with_root(root).expect("sandbox provider"));
    let recorder: Arc<dyn HostIoRecorder> = Arc::new(InMemoryHostIoTranscript::recording());
    orchestrator.set_host_io(provider, Some(recorder));
    let capabilities = capabilities
        .iter()
        .map(|capability| (*capability).to_string())
        .collect();
    let package = ExtensionPackage {
        extension_id: "fs-module-object-regression".into(),
        source: source.into(),
        source_file: None,
        module_root: None,
        capabilities,
        version: "1.0.0".into(),
        metadata: BTreeMap::new(),
    };
    let result = orchestrator
        .execute(&package)
        .map_err(|error| format!("{error:?}"))?;
    Ok((
        result
            .console_output
            .into_iter()
            .map(|entry| entry.message)
            .collect(),
        result.host_effect_transcript.len(),
    ))
}

#[test]
fn module_values_and_extracted_functions_need_no_filesystem_authority() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run(
        "const fs = require('fs'); const {readFileSync: read} = fs; \
         function load() { return require('node:fs'); } \
         console.log(typeof fs, typeof read, load() === fs); \
         console.log(require('fs/promises') === fs.promises, \
           require('node:fs/promises') === fs.promises, \
           fs.promises.constants === fs.constants);",
        root.path(),
        &[],
    )
    .expect("constructing a module grants no host authority");
    assert_eq!(output, ["object function true", "true true true"]);
    assert_eq!(
        std::fs::read_dir(root.path()).expect("directory").count(),
        0
    );
}

#[test]
fn extracted_read_functions_execute_with_only_read_authority() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let output = run(
        "const {readFileSync: read, statSync: stat} = require('fs'); \
         function invoke(f) { return f('input.txt', 'utf8'); } \
         console.log(invoke(read), stat('input.txt').size); \
         console.log((() => require('node:fs'))().readFileSync === read);",
        root.path(),
        &["fs_read"],
    )
    .expect("first-class read traverses the real provider");
    assert_eq!(output, ["native bytes 12", "true"]);
}

#[test]
fn extracted_writes_and_descriptor_methods_modify_real_files() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run(
        "const fs = require('fs'); const {writeFileSync: write, appendFileSync: append, \
         openSync: open, writeSync: put, closeSync: close, readFileSync: read} = fs; \
         write('result.txt', 'one'); append('result.txt', '-two'); \
         const fd = open('fd.txt', 'w'); console.log(put(fd, 'fd-data')); close(fd); \
         console.log(read('result.txt', 'utf8'), read('fd.txt', 'utf8'));",
        root.path(),
        &["fs_read", "fs_write"],
    )
    .expect("writes execute through native host I/O");
    assert_eq!(output, ["7", "one-two fd-data"]);
    assert_eq!(
        std::fs::read(root.path().join("result.txt")).expect("written"),
        b"one-two"
    );
    assert_eq!(
        std::fs::read(root.path().join("fd.txt")).expect("fd written"),
        b"fd-data"
    );
}

#[test]
fn first_class_writes_do_not_gain_authority_from_the_module_object() {
    let root = tempfile::tempdir().expect("sandbox");
    let result = run(
        "const write = require('fs').writeFileSync; \
         write('forbidden.txt', 'not permitted'); console.log('authority bypass');",
        root.path(),
        &["fs_read"],
    );
    assert!(
        !root.path().join("forbidden.txt").exists(),
        "denied write reached disk"
    );
    let error = result.expect_err("invoking an extracted writer needs FsWrite authority");
    assert!(
        error.to_ascii_lowercase().contains("capabil"),
        "must fail for authority, not an unrelated parse/lowering error: {error}"
    );
}

#[test]
fn nested_and_bound_callbacks_retain_native_deferred_completion() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "callback bytes").expect("input");
    let output = run(
        "function load() { return require('fs').readFile; } \
         let inline = true; \
         function done(label, error, value) { console.log(label, inline, error, value); } \
         load()('input.txt', 'utf8', done.bind(null, 'read')); \
         inline = false; console.log('scheduled');",
        root.path(),
        &["fs_read"],
    )
    .expect("native callback queue drains");
    assert_eq!(output, ["scheduled", "read false null callback bytes"]);
}

#[test]
fn invalid_callbacks_are_rejected_before_writing() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run(
        "const {writeFile: write} = require('fs'); \
         try { write('invalid.txt', 'bad', 3); } \
         catch (error) { console.log(error instanceof TypeError, error.code); }",
        root.path(),
        &["fs_read", "fs_write"],
    )
    .expect("argument validation is catchable");
    assert_eq!(output, ["true ERR_INVALID_ARG_TYPE"]);
    assert!(!root.path().join("invalid.txt").exists());
}

#[test]
fn invalid_write_data_never_truncates_or_records_a_host_effect() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("keep.txt"), "unchanged").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); \
         function attempt(write, value) { \
           try { write('keep.txt', value); console.log('unexpected success'); } \
           catch (error) { console.log(error instanceof TypeError); } \
         } \
         attempt(fs.writeFileSync, undefined); attempt(fs.writeFileSync, null); \
         attempt(fs.writeFileSync, 17); attempt(fs.writeFileSync, true); \
         attempt(fs.writeFileSync, {}); attempt(fs.writeFileSync, [65]); \
         attempt(fs.appendFileSync, undefined); \
         try { require('node:fs').writeFileSync('keep.txt'); } \
         catch (error) { console.log(error instanceof TypeError); } \
         try { fs.writeFile('keep.txt', undefined, () => console.log('unexpected callback')); } \
         catch (error) { console.log(error instanceof TypeError); } \
         require('fs/promises').writeFile('keep.txt', undefined) \
           .then(() => console.log('unexpected promise success')) \
           .catch(error => console.log(error instanceof TypeError));",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_write",
        ],
    )
    .expect("invalid arguments are catchable through all filesystem call forms");
    assert_eq!(output, vec!["true"; 10]);
    assert_eq!(effects, 0, "argument errors must precede provider dispatch");
    assert_eq!(
        std::fs::read(root.path().join("keep.txt")).unwrap(),
        b"unchanged"
    );
}

#[test]
fn invalid_paths_never_reach_the_provider_or_coerce_guest_objects() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("keep.txt"), "unchanged").expect("input");
    // Reject unsupported path objects without running guest coercion code.
    // Node v24 probes the fd overload and coerces the forged object once;
    // the zero-coercion assertion here tests our explicit path boundary.
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); let coercions = 0; \
         const forged = { toString() { coercions += 1; return 'keep.txt'; } }; \
         for (const path of [undefined, null, true, forged, 'bad\\0path']) { \
           try { fs.readFileSync(path); console.log('unexpected read'); } \
           catch (error) { console.log(error instanceof TypeError); } \
         } \
         try { fs.renameSync('keep.txt', undefined); } \
         catch (error) { console.log(error instanceof TypeError); } \
         try { fs.copyFileSync('keep.txt', null); } \
         catch (error) { console.log(error instanceof TypeError); } \
         console.log(fs.existsSync(undefined), fs.existsSync(null), coercions);",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
            "fs_write",
        ],
    )
    .expect("invalid path arguments remain local validation failures");
    let mut expected = vec!["true"; 7];
    expected.push("false false 0");
    assert_eq!(output, expected);
    assert_eq!(effects, 0, "invalid paths must not consume host effects");
    assert_eq!(
        std::fs::read(root.path().join("keep.txt")).unwrap(),
        b"unchanged"
    );
}

#[test]
fn filesystem_writes_preserve_typed_array_and_data_view_byte_windows() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run(
        "const fs = require('fs'); \
         const storage = new Uint8Array([0, 65, 66, 67, 68, 0]); \
         const words = new Uint16Array(storage.buffer, 2, 1); \
         const data = new DataView(storage.buffer, 1, 4); \
         fs.writeFileSync('words.bin', words); fs.writeFileSync('view.bin', data); \
         fs.appendFileSync('view.bin', new Uint8Array(storage.buffer, 4, 1)); \
         console.log(fs.readFileSync('words.bin', 'hex'), fs.readFileSync('view.bin', 'hex')); \
         fs.writeFileSync(Buffer.from('buffer-path.txt'), 'bytes'); \
         console.log(fs.readFileSync(Buffer.from('buffer-path.txt'), 'utf8'));",
        root.path(),
        &["fs_read", "fs_write"],
    )
    .expect("native byte windows must not be stringified or narrowed per element");
    assert_eq!(output, ["4243 4142434444", "bytes"]);
    assert_eq!(std::fs::read(root.path().join("words.bin")).unwrap(), b"BC");
    assert_eq!(
        std::fs::read(root.path().join("view.bin")).unwrap(),
        b"ABCDD"
    );
}

#[test]
fn filesystem_promise_errors_reject_and_metadata_methods_return_promises() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "promise bytes").expect("input");
    let output = run(
        "const {readFile: read, stat} = require('fs/promises'); \
         const pending = read('input.txt', 'utf8'); console.log(pending instanceof Promise); \
         pending.then(value => console.log(value)).then(() => stat('input.txt')) \
         .then(info => console.log(info.size)).then(() => read('absent.txt')) \
         .catch(error => console.log(error.code));",
        root.path(),
        &["fs_read"],
    )
    .expect("promises settle through the engine");
    assert_eq!(output, ["true", "promise bytes", "13", "ENOENT"]);
}

#[test]
fn call_only_promise_reads_preserve_native_io_completion_order() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "promise bytes").expect("input");
    for (declaration, read) in [
        ("", "require('fs/promises').readFile"),
        ("", "require('node:fs/promises').readFile"),
        ("", "require('fs').promises.readFile"),
        ("const io = require('node:fs/promises');", "io.readFile"),
        ("const {readFile: read} = require('fs/promises');", "read"),
        ("const io = require('fs').promises;", "io.readFile"),
        ("const {promises: io} = require('node:fs');", "io.readFile"),
        ("const io = require('fs');", "io.promises.readFile"),
    ] {
        let source = format!(
            "{declaration} let inline = true; \
             const pending = {read}('input.txt', 'utf8'); \
             pending.then(value => console.log('resolved', inline, value)); \
             Promise.resolve().then(() => console.log('microtask')); \
             console.log(pending instanceof Promise); inline = false;"
        );
        let (output, effects) = run_granting_with_effect_count(
            &source,
            root.path(),
            &[
                "vm_dispatch",
                "heap_allocate",
                "builtin",
                "console",
                "fs_read",
            ],
        )
        .unwrap_or_else(|error| panic!("native call-only Promise read: {source}: {error}"));
        // Promise.resolve(readFileSync(...)) would settle the read before the
        // already-queued microtask. The native I/O completion must remain later.
        assert_eq!(
            output,
            ["true", "microtask", "resolved false promise bytes"],
            "{source}"
        );
        assert_eq!(effects, 1, "exactly one mediated read: {source}");
    }
}

#[test]
fn call_only_promise_read_adopts_buffer_then_at_io_completion() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "promise bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "let calls = 0; let finished = false; \
         Buffer.prototype.then = function(resolve) { calls += 1; resolve('adopted'); }; \
         require('fs/promises').readFile('input.txt') \
           .then(value => console.log('fulfilled', finished, value, calls)); \
         Promise.resolve().then(() => console.log('microtask', calls)); \
         finished = true;",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("filesystem completion uses PromiseResolve including observable then adoption");
    assert_eq!(output, ["microtask 0", "fulfilled true adopted 1"]);
    assert_eq!(effects, 1);
}

#[test]
fn call_only_promise_read_errors_reject_without_synchronous_escape() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "promise bytes").expect("input");
    let (missing, effects) = run_granting_with_effect_count(
        "try { \
           const pending = require('fs/promises').readFile('absent.txt', 'utf8'); \
           console.log('returned', pending instanceof Promise); \
           pending.then(() => console.log('unexpected success'), \
             error => console.log('rejected', error.code)); \
           Promise.resolve().then(() => console.log('microtask')); \
         } catch (error) { console.log('unexpected synchronous failure', error.code); }",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("a filesystem error settles the returned Promise");
    assert_eq!(missing, ["returned true", "microtask", "rejected ENOENT"]);
    assert_eq!(effects, 1, "the failed provider read remains recorded");

    let (invalid, effects) = run_granting_with_effect_count(
        "try { \
           const pending = require('node:fs/promises').readFile('input.txt', 'not-an-encoding'); \
           console.log('returned', pending instanceof Promise); \
           pending.then(() => console.log('unexpected success'), \
             error => console.log('rejected', error instanceof TypeError)); \
         } catch (error) { console.log('unexpected synchronous failure'); }",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("argument validation rejects within the Promise executor");
    assert_eq!(invalid, ["returned true", "rejected true"]);
    assert_eq!(
        effects, 0,
        "invalid encoding is rejected before provider dispatch"
    );
}

#[test]
fn call_only_promise_reads_require_filesystem_authority_before_host_effects() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "private bytes").expect("input");
    let provider = Arc::new(SandboxedHostIo::with_root(root.path()).expect("sandbox provider"));
    let recording = Arc::new(InMemoryHostIoTranscript::recording());
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig::default());
    orchestrator.set_host_io(provider, Some(recording.clone()));
    let package = ExtensionPackage {
        extension_id: "call-only-promise-read-authority".into(),
        source: "require('fs/promises').readFile('input.txt', 'utf8').catch(() => {});".into(),
        source_file: None,
        module_root: None,
        capabilities: ["vm_dispatch", "heap_allocate", "builtin"]
            .into_iter()
            .map(str::to_string)
            .collect(),
        version: "1.0.0".into(),
        metadata: BTreeMap::new(),
    };
    let error = orchestrator
        .execute(&package)
        .expect_err("FsRead is not granted");
    let message = format!("{error:?}");
    assert!(
        message.contains("CapabilityDenied") && message.contains("fs:read"),
        "{message}"
    );
    assert!(
        recording.entries().is_empty(),
        "denied Promise reads must not reach the provider"
    );
}

#[test]
fn facade_promise_reads_resolve_accessors_and_inherited_encoding_options() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); let gets = 0; \
         const options = { get encoding() { gets++; return 'utf8'; } }; \
         fs.promises.readFile('input.txt', options).then(text => { \
           console.log(typeof text, text, gets > 0); \
           return fs.promises.readFile('input.txt', Object.create({encoding: 'utf8'})); \
         }).then(text => { console.log(typeof text, text); \
           return fs.promises.readFile('input.txt'); \
         }).then(bytes => console.log(Buffer.isBuffer(bytes), bytes.length));",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("full-facade reads preserve JavaScript options with only FsRead authority");
    assert_eq!(
        output,
        ["string native bytes true", "string native bytes", "true 12"]
    );
    assert_eq!(
        effects, 3,
        "each Promise reads through the existing host boundary exactly once"
    );
}

#[test]
fn facade_promise_read_pre_abort_needs_no_filesystem_authority_or_effect() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "private bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); const controller = new AbortController(); \
         controller.abort(false); \
         const pending = fs.promises.readFile('input.txt', {signal: controller.signal}); \
         console.log('returned', pending instanceof Promise); \
         pending.then(() => console.log('unexpected success'), \
           error => console.log(error.name, error.code, error.cause));",
        root.path(),
        &["vm_dispatch", "heap_allocate", "builtin", "console"],
    )
    .expect("pre-aborted reads reject without needing an FsRead grant");
    assert_eq!(output, ["returned true", "AbortError ABORT_ERR false"]);
    assert_eq!(
        effects, 0,
        "pre-abort must never reach the provider or recorder"
    );
}

#[test]
fn facade_promise_read_checks_abort_at_native_completion_without_erasing_effects() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "completed read").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); const controller = new AbortController(); \
         const pending = fs.promises.readFile('input.txt', \
           {encoding: 'utf8', signal: controller.signal}); \
         controller.abort('after read'); \
         pending.then(() => console.log('unexpected success'), \
           error => console.log(error.name, error.code, error.cause));",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("cancellation before completion rejects the caller's Promise");
    assert_eq!(output, ["AbortError ABORT_ERR after read"]);
    assert_eq!(
        effects, 1,
        "the already-completed read remains in the effect transcript"
    );
}

#[test]
fn empty_encoding_preserves_binary_bytes_and_async_delivery_bd_x8ote() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input"), [0xff, 0, 0x80]).expect("input");
    for (source, expected) in [
        (
            "const b = require('node:fs').readFileSync('input', ''); \
             console.log(Buffer.isBuffer(b), b.toString('hex'));",
            vec!["true ff0080"],
        ),
        (
            "let gets = 0; const fs = require('fs'); \
             const b = fs.readFileSync('input', {get encoding() { gets++; return ''; }}); \
             console.log(Buffer.isBuffer(b), b.toString('hex'), gets);",
            vec!["true ff0080 1"],
        ),
        (
            "require('fs/promises').readFile('input', '').then( \
               b => console.log(Buffer.isBuffer(b), b.toString('hex'))); \
             console.log('queued');",
            vec!["queued", "true ff0080"],
        ),
        (
            "require('fs').readFile('input', {encoding: ''}, \
               (e, b) => console.log(e === null, Buffer.isBuffer(b), b.toString('hex'))); \
             console.log('queued');",
            vec!["queued", "true true ff0080"],
        ),
        (
            "require('fs').readFile('input', 'buffer', \
               (e, b) => console.log(e.code, typeof b)); console.log('queued');",
            vec!["queued", "ERR_UNKNOWN_ENCODING undefined"],
        ),
        (
            "require('fs/promises').readFile('input', 'buffer').then( \
               () => console.log('unexpected'), e => console.log(e.code)); console.log('queued');",
            vec!["queued", "ERR_UNKNOWN_ENCODING"],
        ),
    ] {
        let (output, effects) = run_granting_with_effect_count(
            source,
            root.path(),
            &[
                "vm_dispatch",
                "heap_allocate",
                "builtin",
                "console",
                "fs_read",
            ],
        )
        .unwrap_or_else(|error| panic!("{source}: {error}"));
        assert_eq!(output, expected, "{source}");
        assert_eq!(effects, 1, "{source}");
    }
}

#[test]
fn filesystem_option_errors_preserve_read_order_and_authority_bd_x8ote() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("empty"), "").expect("empty");
    std::fs::write(root.path().join("input"), "abc").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        r#"
        const fs = require('fs');
        try { fs.readFileSync('missing', 'nope'); } catch (e) { console.log(String(e)); }
        try { fs.readFileSync('missing', 'buffer'); } catch (e) { console.log(e.code); }
        try { fs.readFileSync('input', 'buffer'); } catch (e) { console.log(String(e)); }
        console.log(fs.readFileSync('empty', 'buffer') === '');
        try { fs.realpathSync('input', 5); } catch (e) { console.log(e.message); }
        try { fs.readdirSync('.', {encoding: 'bad'}); } catch (e) { console.log(e.code); }
        try { fs.readFileSync('input', {flag: 'nonsense'}); } catch (e) { console.log(e.code); }
        "#,
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("option validation and post-read decode failures are catchable");
    assert_eq!(
        output,
        [
            "TypeError [ERR_INVALID_ARG_VALUE]: The argument 'encoding' is invalid encoding. Received 'nope'",
            "ENOENT",
            "TypeError [ERR_UNKNOWN_ENCODING]: Unknown encoding: buffer",
            "true",
            "The \"options\" argument must be one of type string or object. Received type number (5)",
            "ERR_INVALID_ARG_VALUE",
            "ERR_INVALID_ARG_VALUE",
        ]
    );
    assert_eq!(
        effects, 3,
        "only the three 'buffer' reads reach the provider"
    );
}

#[test]
fn direct_fs_checks_mode_and_position_before_dispatch_bd_x8ote() {
    let root = tempfile::tempdir().expect("sandbox");
    let (output, effects) = run_granting_with_effect_count(
        r#"
        const fs = require('node:fs');
        try { fs.accessSync('missing', 'read'); } catch (e) { console.log(e.code, String(e)); }
        try { fs.accessSync('missing', 8); } catch (e) { console.log(e.code, String(e)); }
        const b = Buffer.alloc(1);
        try { fs.readSync(12345, b, 0, 1, 'bad'); } catch (e) { console.log(String(e)); }
        try { fs.readSync(12345, b, 0, 1, -2n); } catch (e) { console.log(e.message); }
        "#,
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("direct validation");
    assert_eq!(effects, 0);
    assert_eq!(
        output,
        [
            "ERR_INVALID_ARG_TYPE TypeError: mode must be int32 or null/undefined",
            "ERR_OUT_OF_RANGE RangeError: mode is out of range: >= 0 && <= 7",
            "TypeError [ERR_INVALID_ARG_TYPE]: The \"position\" argument must be of type bigint or integer. Received type string ('bad')",
            "The value of \"position\" is out of range. It must be >= -1 && <= 9223372036854775806. Received -2n",
        ]
    );
    std::fs::write(root.path().join("input"), "ABC").expect("input");
    assert_eq!(
        run(
            "const fs = require('fs'); const fd = fs.openSync('input', 'r'); \
             const b = Buffer.alloc(2); fs.readSync(fd, b, 0, 1, 2n); \
             fs.readSync(fd, b, 1, 1, -1n); fs.closeSync(fd); console.log(b.toString());",
            root.path(),
            &["fs_read", "fs_write"],
        )
        .expect("positioned BigInt read preserves cursor"),
        ["CA"]
    );
}

#[test]
fn facade_sync_reads_resolve_options_and_ignore_only_the_aborted_state() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); console.log(typeof fs); \
         const controller = new AbortController(); controller.abort(false); \
         console.log(fs.readFileSync('input.txt', \
           {get encoding() { return 'utf8'; }, signal: controller.signal})); \
         console.log(fs.readFileSync('input.txt', Object.create({encoding: 'utf8'}))); \
         const ignored = () => { throw new Error('not a callback'); }; \
         const bytes = fs.readFileSync('input.txt', ignored); \
         console.log(Buffer.isBuffer(bytes), bytes.length); \
         try { fs.readFileSync('input.txt', {get encoding() { throw 'option failure'; }}); } \
         catch (error) { console.log(error); }",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("sync facade reads resolve options without adding writable descriptors");
    assert_eq!(
        output,
        [
            "object",
            "native bytes",
            "native bytes",
            "true 12",
            "option failure"
        ]
    );
    assert_eq!(
        effects, 3,
        "throwing options must not produce a fourth read"
    );
}

#[test]
fn facade_callback_reads_normalize_options_before_scheduled_delivery() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); \
         fs.readFile('input.txt', Object.create({encoding: 'utf8'}), \
           (error, text) => console.log(error === null, typeof text, text)); \
         fs.readFile('input.txt', {get encoding() { return 'utf8'; }}, \
           (error, text) => console.log(error === null, typeof text, text)); \
         console.log('queued'); \
         try { fs.readFile('input.txt', {get encoding() { throw 'option failure'; }}, \
           () => console.log('unexpected callback')); } catch (error) { console.log(error); }",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("callback reads retain the native I/O lane without Timer or FsWrite grants");
    assert_eq!(
        output,
        [
            "queued",
            "option failure",
            "true string native bytes",
            "true string native bytes"
        ]
    );
    assert_eq!(
        effects, 2,
        "option rejection does not dispatch or schedule host work"
    );
}

#[test]
fn facade_callback_pre_abort_completes_synchronously_without_host_authority() {
    let root = tempfile::tempdir().expect("sandbox");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); const controller = new AbortController(); \
         controller.abort(false); let synchronous = true; \
         const options = {signal: controller.signal, get flag() { throw 'unexpected flag'; }}; \
         fs.readFile('not-read.txt', options, function(error) { \
           console.log(synchronous, error.name, error.code, error.cause, arguments.length); }); \
         synchronous = false; console.log('returned'); \
         try { fs.readFile('not-read.txt', options, () => { throw 'callback failure'; }); } \
         catch (error) { console.log(error); }",
        root.path(),
        &["vm_dispatch", "heap_allocate", "builtin", "console"],
    )
    .expect("pre-abort callback needs neither an I/O grant nor a Timer grant");
    assert_eq!(
        output,
        [
            "true AbortError ABORT_ERR false 1",
            "returned",
            "callback failure"
        ]
    );
    assert_eq!(effects, 0);
}

#[test]
fn facade_callback_abort_at_delivery_preserves_the_completed_effect() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); const controller = new AbortController(); \
         fs.readFile('input.txt', {signal: controller.signal}, function(error) { \
           console.log(error.name, error.code, error.cause, arguments.length); }); \
         controller.abort('after read');",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("late cancellation changes callback completion, not the recorded prefix");
    assert_eq!(output, ["AbortError ABORT_ERR after read 1"]);
    assert_eq!(effects, 1);
}

#[test]
fn facade_callback_signal_getter_errors_are_throws_without_host_authority() {
    let root = tempfile::tempdir().expect("sandbox");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); \
         try { fs.readFile('not-read.txt', \
           {signal: {get aborted() { throw 'aborted getter'; }}}, \
           () => console.log('unexpected callback')); } catch (error) { console.log(error); } \
         try { fs.readFile('not-read.txt', \
           {signal: {aborted: true, get reason() { throw 'reason getter'; }}}, \
           () => console.log('unexpected callback')); } catch (error) { console.log(error); }",
        root.path(),
        &["vm_dispatch", "heap_allocate", "builtin", "console"],
    )
    .expect("signal accessors retain their synchronous exception boundary");
    assert_eq!(output, ["aborted getter", "reason getter"]);
    assert_eq!(effects, 0);
}

#[test]
fn facade_sync_read_validates_signal_presence_without_observing_abort_status() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); \
         const signal = {get aborted() { throw 'unexpected status getter'; }}; \
         console.log(fs.readFileSync('input.txt', {encoding: 'utf8', signal}));",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("synchronous reads ignore cancellation status getters like Node");
    assert_eq!(output, ["native bytes"]);
    assert_eq!(effects, 1);
}

#[test]
fn facade_sync_default_options_do_not_observe_inherited_signal() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("input.txt"), "native bytes").expect("input");
    let (output, effects) = run_granting_with_effect_count(
        "const fs = require('fs'); console.log(typeof fs); \
         let signalReads = 0; let encodingReads = 0; \
         Object.defineProperty(Object.prototype, 'signal', {configurable: true, \
           get() { signalReads++; throw 'prototype signal'; }}); \
         try { \
           console.log(Buffer.isBuffer(fs.readFileSync('input.txt'))); \
           console.log(Buffer.isBuffer(fs.readFileSync('input.txt', undefined))); \
           console.log(Buffer.isBuffer(fs.readFileSync('input.txt', null))); \
           console.log(Buffer.isBuffer(fs.readFileSync('input.txt', () => {}))); \
           console.log(signalReads); \
           try { fs.readFileSync('input.txt', 'utf8'); } catch (error) { console.log(error); } \
           try { fs.readFileSync('input.txt', {}); } catch (error) { console.log(error); } \
           Object.defineProperty(Object.prototype, 'encoding', {configurable: true, \
             get() { encodingReads++; return 'utf8'; }}); \
           console.log(fs.readFileSync('input.txt', null)); \
           console.log(signalReads, encodingReads); \
         } finally { delete Object.prototype.signal; delete Object.prototype.encoding; }",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "fs_read",
        ],
    )
    .expect("sync default options preserve encoding without consulting signal");
    assert_eq!(
        output,
        [
            "object",
            "true",
            "true",
            "true",
            "true",
            "0",
            "prototype signal",
            "prototype signal",
            "native bytes",
            "2 1"
        ]
    );
    assert_eq!(
        effects, 5,
        "only the successful sync reads reach the provider"
    );
}

#[test]
fn lexical_require_is_not_replaced_and_guest_globals_do_not_capture_the_facade() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run(
        "const Promise = 'guest'; const Reflect = 'guest'; const Object = 'guest'; \
         function custom(require) { return require('fs'); } \
         console.log(custom(name => 'custom:' + name)); \
         const fs = require('fs'); console.log(typeof fs.readFileSync, fs.constants.R_OK); \
         { const require = name => 'block:' + name; console.log(require('node:fs')); }",
        root.path(),
        &[],
    )
    .expect("lexical shadowing is preserved");
    assert_eq!(output, ["custom:fs", "function 4", "block:node:fs"]);
}

/// Building the module calls no builtin, so a program holding only its
/// filesystem and console grants runs; `fs.constants` was `Object.freeze`d,
/// which needed the builtin capability. The output is Node v22.2.0's.
#[test]
fn module_construction_needs_no_builtin_authority() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run_granting(
        "const fs = require('fs'); fs.writeFileSync('out.txt', 'bytes'); \
         console.log(fs.readFileSync('out.txt', 'utf8'), fs.constants.R_OK);",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "console",
            "fs_read",
            "fs_write",
        ],
    )
    .expect("an fs program runs on its filesystem grants alone");
    assert_eq!(output, ["bytes 4"]);
}

/// Like Node's, `fs.constants` is not frozen, and fs/promises shares it.
/// Expected line: Node v22.2.0's output.
///
/// No-claim: Node's has a null prototype; the engine's inherits from
/// Object.prototype, because a `{ __proto__: null }` literal is scored as
/// prototype pollution by the agent-sandbox guardplane (bd-9vouw.60's
/// benign read_granted_file program was suspended) and Object.create(null)
/// needs the builtin capability.
#[test]
fn constants_are_unfrozen_data_shared_with_fs_promises() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run(
        "const c = require('fs').constants; \
         console.log(Object.isFrozen(c), c.F_OK, c.R_OK, c.W_OK, c.X_OK, \
           require('fs/promises').constants === c);",
        root.path(),
        &[],
    )
    .expect("constants are plain data");
    assert_eq!(output, ["false 0 4 2 1 true"]);
}

/// The expected lines are what Node prints for the same program.
#[test]
fn failed_operations_describe_themselves_as_in_node() {
    let rows = [
        (
            "fs.readFileSync('missing.txt', 'utf8')",
            "ENOENT: no such file or directory, open 'missing.txt'|-2,ENOENT,open,missing.txt",
        ),
        (
            "fs.readFileSync('dir')",
            "EISDIR: illegal operation on a directory, read|-21,EISDIR,read",
        ),
        (
            "fs.readFileSync('file.txt/x')",
            "ENOTDIR: not a directory, open 'file.txt/x'|-20,ENOTDIR,open,file.txt/x",
        ),
        (
            "fs.writeFileSync('no/such.txt', 'x')",
            "ENOENT: no such file or directory, open 'no/such.txt'|-2,ENOENT,open,no/such.txt",
        ),
        (
            "fs.writeFileSync('dir', 'x')",
            "EISDIR: illegal operation on a directory, open 'dir'|-21,EISDIR,open,dir",
        ),
        (
            "fs.appendFileSync('no/such.txt', 'x')",
            "ENOENT: no such file or directory, open 'no/such.txt'|-2,ENOENT,open,no/such.txt",
        ),
        (
            "fs.openSync('missing.txt', 'r')",
            "ENOENT: no such file or directory, open 'missing.txt'|-2,ENOENT,open,missing.txt",
        ),
        (
            "fs.openSync('file.txt', 'wx')",
            "EEXIST: file already exists, open 'file.txt'|-17,EEXIST,open,file.txt",
        ),
        (
            "fs.truncateSync('missing.txt', 1)",
            "ENOENT: no such file or directory, open 'missing.txt'|-2,ENOENT,open,missing.txt",
        ),
        (
            "fs.statSync('missing.txt')",
            "ENOENT: no such file or directory, stat 'missing.txt'|-2,ENOENT,stat,missing.txt",
        ),
        (
            "fs.lstatSync('missing.txt')",
            "ENOENT: no such file or directory, lstat 'missing.txt'|-2,ENOENT,lstat,missing.txt",
        ),
        (
            "fs.accessSync('missing.txt')",
            "ENOENT: no such file or directory, access 'missing.txt'|-2,ENOENT,access,missing.txt",
        ),
        (
            "fs.readdirSync('missing')",
            "ENOENT: no such file or directory, scandir 'missing'|-2,ENOENT,scandir,missing",
        ),
        (
            "fs.readdirSync('file.txt')",
            "ENOTDIR: not a directory, scandir 'file.txt'|-20,ENOTDIR,scandir,file.txt",
        ),
        (
            "fs.mkdirSync('dir')",
            "EEXIST: file already exists, mkdir 'dir'|-17,EEXIST,mkdir,dir",
        ),
        (
            "fs.mkdirSync('file.txt', { recursive: true })",
            "EEXIST: file already exists, mkdir 'file.txt'|-17,EEXIST,mkdir,file.txt",
        ),
        (
            "fs.mkdtempSync('no/such')",
            "ENOENT: no such file or directory, mkdtemp 'no/suchXXXXXX'\
             |-2,ENOENT,mkdtemp,no/suchXXXXXX",
        ),
        (
            "fs.unlinkSync('missing.txt')",
            "ENOENT: no such file or directory, unlink 'missing.txt'|-2,ENOENT,unlink,missing.txt",
        ),
        (
            "fs.unlinkSync('dir')",
            "EISDIR: illegal operation on a directory, unlink 'dir'|-21,EISDIR,unlink,dir",
        ),
        (
            "fs.rmSync('missing.txt')",
            "ENOENT: no such file or directory, lstat 'missing.txt'|-2,ENOENT,lstat,missing.txt",
        ),
        (
            "fs.rmdirSync('full')",
            "ENOTEMPTY: directory not empty, rmdir 'full'|-39,ENOTEMPTY,rmdir,full",
        ),
        (
            "fs.renameSync('missing.txt', 'other.txt')",
            "ENOENT: no such file or directory, rename 'missing.txt' -> 'other.txt'\
             |-2,ENOENT,rename,missing.txt,other.txt",
        ),
        (
            "fs.copyFileSync('missing.txt', 'other.txt')",
            "ENOENT: no such file or directory, copyfile 'missing.txt' -> 'other.txt'\
             |-2,ENOENT,copyfile,missing.txt,other.txt",
        ),
        (
            "fs.symlinkSync('file.txt', 'dir')",
            "EEXIST: file already exists, symlink 'file.txt' -> 'dir'\
             |-17,EEXIST,symlink,file.txt,dir",
        ),
        (
            "fs.readlinkSync('missing.txt')",
            "ENOENT: no such file or directory, readlink 'missing.txt'\
             |-2,ENOENT,readlink,missing.txt",
        ),
        (
            "fs.chmodSync('missing.txt', 0o600)",
            "ENOENT: no such file or directory, chmod 'missing.txt'|-2,ENOENT,chmod,missing.txt",
        ),
        (
            "fs.utimesSync('missing.txt', 1, 1)",
            "ENOENT: no such file or directory, utime 'missing.txt'|-2,ENOENT,utime,missing.txt",
        ),
        (
            "fs.closeSync(9999)",
            "EBADF: bad file descriptor, close|-9,EBADF,close",
        ),
        (
            "fs.fstatSync(9999)",
            "EBADF: bad file descriptor, fstat|-9,EBADF,fstat",
        ),
        (
            "fs.readSync(9999, Buffer.alloc(4))",
            "EBADF: bad file descriptor, read|-9,EBADF,read",
        ),
        (
            "fs.writeSync(9999, 'x')",
            "EBADF: bad file descriptor, write|-9,EBADF,write",
        ),
    ];
    for (call, expected) in rows {
        let root = tempfile::tempdir().expect("sandbox");
        std::fs::write(root.path().join("file.txt"), "x").expect("file");
        std::fs::create_dir(root.path().join("dir")).expect("empty directory");
        std::fs::create_dir(root.path().join("full")).expect("full directory");
        std::fs::write(root.path().join("full/a.txt"), "a").expect("entry");
        let output = run(
            &format!(
                "const fs = require('fs'); \
                 try {{ {call}; console.log('no error'); }} catch (e) {{ \
                 const f = [e.errno, e.code, e.syscall, e.path, e.dest]; \
                 console.log(e.message + '|' + f.filter((x) => x !== undefined).join()); \
                 console.log(e instanceof Error, e.name, String(e) === 'Error: ' + e.message); }}"
            ),
            root.path(),
            &["fs_read", "fs_write"],
        )
        .unwrap_or_else(|error| panic!("{call}: {error}"));
        assert_eq!(output, [expected, "true Error true"], "{call}");
    }
}

/// The same object reaches a callback and a rejected promise.
#[test]
fn a_failed_operation_describes_itself_to_callbacks_and_promises() {
    let root = tempfile::tempdir().expect("sandbox");
    let output = run_granting(
        "const fs = require('fs'); \
         const show = (e) => console.log(e.message, Object.keys(e).join(), e.errno, e.path); \
         fs.stat('a.txt', (e) => { show(e); fs.promises.unlink('b.txt').catch((e) => { \
         show(e); fs.promises.rename('c.txt', 'd.txt').catch(show); }); });",
        root.path(),
        &[
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "timer",
            "fs_read",
            "fs_write",
        ],
    )
    .expect("failures are delivered");
    assert_eq!(
        output,
        [
            "ENOENT: no such file or directory, stat 'a.txt' errno,code,syscall,path -2 a.txt",
            "ENOENT: no such file or directory, unlink 'b.txt' errno,code,syscall,path -2 b.txt",
            "ENOENT: no such file or directory, rename 'c.txt' -> 'd.txt' \
             errno,code,syscall,path,dest -2 c.txt",
        ]
    );
}

/// The expected lines are what Node 22, 24 and 26 print for the same program.
#[test]
fn status_calls_answer_as_in_node() {
    let long = "x".repeat(300);
    let too_long =
        |call: &str| format!("Error ENAMETOOLONG ENAMETOOLONG: name too long, {call} '{long}'");
    let missing = |call: &str, name: &str| {
        format!("Error ENOENT ENOENT: no such file or directory, {call} '{name}'")
    };
    let mut rows: Vec<(String, String)> = Vec::new();
    for name in ["stat", "lstat"] {
        let mut row = |arguments: &str, expected: String| {
            rows.push((format!("fs.{name}Sync({arguments})"), expected));
        };
        for path in ["missing", "dir/none/x", ""] {
            row(
                &format!("'{path}', {{ throwIfNoEntry: false }}"),
                "undefined".into(),
            );
        }
        // The setting is about a missing file, and only `false` counts.
        row("long, { throwIfNoEntry: false }", too_long(name));
        for other in ["undefined", "null", "0", "''", "true"] {
            row(
                &format!("'missing', {{ throwIfNoEntry: {other} }}"),
                missing(name, "missing"),
            );
        }
        row(
            "'missing', { throwIfNoEntry: false, bigint: true }",
            "undefined".into(),
        );
        for (options, size) in [
            ("{ throwIfNoEntry: false }", "number 10"),
            ("{ bigint: true }", "bigint 10"),
            ("{ bigint: 1 }", "number 10"),
        ] {
            rows.push((
                format!(
                    "(() => {{ const {{ size }} = fs.{name}Sync('a.txt', {options}); \
                         return typeof size + ' ' + size; }})()"
                ),
                size.into(),
            ));
        }
    }
    rows.push((
        "(() => { const s = fs.statSync('a.txt', { bigint: true }); \
         return [typeof s.mode, typeof s.mtimeMs, s.mtime instanceof Date, s.isFile()]; })()"
            .into(),
        "bigint,bigint,true,true".into(),
    ));
    rows.extend(
        [
            (
                "fs.statSync('a.txt/x', { throwIfNoEntry: false })",
                "undefined".into(),
            ),
            (
                "fs.lstatSync('a.txt/x', { throwIfNoEntry: false })",
                "Error ENOTDIR ENOTDIR: not a directory, lstat 'a.txt/x'".into(),
            ),
            (
                "fs.statSync('loop', { throwIfNoEntry: false })",
                "Error ELOOP ELOOP: too many symbolic links encountered, stat 'loop'".into(),
            ),
            (
                "fs.lstatSync('loop', { throwIfNoEntry: false }).isSymbolicLink()",
                "true".into(),
            ),
            ("fs.existsSync('loop')", "false".into()),
            ("fs.existsSync(long)", "false".into()),
            ("fs.existsSync('a.txt/x')", "false".into()),
            ("fs.openSync(long)", too_long("open")),
            ("fs.readdirSync(long)", too_long("scandir")),
            ("fs.mkdirSync(long)", too_long("mkdir")),
            ("fs.writeFileSync(long, '')", too_long("open")),
            ("fs.accessSync(long)", too_long("access")),
            ("fs.rmSync(long, { force: true })", too_long("lstat")),
            ("fs.cpSync('missing', 'to')", missing("lstat", "missing")),
            (
                "fs.cpSync('dir/missing', 'to')",
                missing("lstat", "dir/missing"),
            ),
            (
                "fs.cpSync('dir/../missing', 'to')",
                missing("lstat", "dir/../missing"),
            ),
            (
                "fs.cpSync('dir/../missing', 'to', { dereference: true })",
                missing("stat", "dir/../missing"),
            ),
            (
                "(() => { try { fs.cpSync('dir/../missing', 'to'); } \
                 catch (e) { return [e.path, e.syscall, e.stack.split('\\n')[0]]; } })()",
                "dir/../missing,lstat,Error: ENOENT: no such file or directory, \
                 lstat 'dir/../missing'"
                    .into(),
            ),
        ]
        .map(|(call, expected): (&str, String)| (call.to_string(), expected)),
    );
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("a.txt"), "text of a\n").expect("file");
    std::fs::create_dir(root.path().join("dir")).expect("directory");
    std::os::unix::fs::symlink("loop", root.path().join("loop")).expect("link to itself");
    let calls: Vec<_> = rows
        .iter()
        .map(|(call, _)| format!("() => {call}"))
        .collect();
    let output = run(
        &format!(
            "const fs = require('fs'); const long = 'x'.repeat(300); \
             for (const f of [{}]) {{ try {{ console.log(String(f())); }} \
             catch (e) {{ console.log(e.name + ' ' + e.code + ' ' + e.message); }} }}",
            calls.join(", ")
        ),
        root.path(),
        &["fs_read", "fs_write"],
    )
    .expect("every row can be caught");
    assert_eq!(output.len(), rows.len());
    for (line, (call, expected)) in output.iter().zip(&rows) {
        assert_eq!(line, expected, "{call}");
    }
}

/// What a status call and a listing answer, as Node 22 prints it, and where it
/// differs also as Node 24 does.
const STATUS_ROWS: [(&str, &str, Option<&str>); 25] = [
    (
        "own(s)",
        "dev,mode,nlink,uid,gid,rdev,blksize,ino,size,blocks,atimeMs,mtimeMs,ctimeMs,birthtimeMs",
        None,
    ),
    (
        "own(b).slice(own(s).length)",
        ",atimeNs,mtimeNs,ctimeNs,birthtimeNs",
        None,
    ),
    (
        "own(Object.getPrototypeOf(b))",
        "constructor,atime,mtime,ctime,birthtime,_checkModeProperty",
        None,
    ),
    (
        "own(base)",
        "constructor,isDirectory,isFile,isBlockDevice,isCharacterDevice,isSymbolicLink,isFIFO,isSocket",
        None,
    ),
    (
        "base === Object.getPrototypeOf(Object.getPrototypeOf(b)) && base.constructor.name",
        "StatsBase",
        None,
    ),
    (
        "[s.constructor.name, b.constructor.name, s instanceof fs.Stats, b instanceof fs.Stats, \
         fs.Stats.length]",
        "Stats,BigIntStats,true,false,14",
        None,
    ),
    (
        "(() => { const d = Object.getOwnPropertyDescriptor(fs.Stats.prototype, 'atime'); \
         return [d.enumerable, d.configurable, d.get.name, d.set.name, d.get.length, d.set.length]; })()",
        "true,true,get,set,0,1",
        None,
    ),
    (
        "(() => { const t = made(); t.mode = 0o040755; return [t.isFile(), t.isDirectory()]; })()",
        "false,true",
        None,
    ),
    (
        "(() => { const t = made(), d = t.mtime; return [d instanceof Date, t.mtime === d, \
         d.getTime(), t.ctime.getTime(), \
         JSON.stringify(Object.getOwnPropertyDescriptor(t, 'mtime'))]; })()",
        r#"true,true,13,14,{"value":"1970-01-01T00:00:00.013Z","writable":true,"enumerable":false,"configurable":false}"#,
        Some(
            r#"true,true,13,14,{"value":"1970-01-01T00:00:00.013Z","writable":true,"enumerable":true,"configurable":true}"#,
        ),
    ),
    (
        "(() => { const t = made(); t.mtime = 5; return [t.mtime, Object.keys(t).includes('mtime')]; })()",
        "5,false",
        Some("5,true"),
    ),
    (
        "Object.freeze(made()).mtime",
        "TypeError: Cannot define property mtime, object is not extensible",
        None,
    ),
    (
        "(() => { const k = []; for (const n in s) k.push(n); return k.slice(14); })()",
        "atime,mtime,ctime,birthtime,_checkModeProperty,isDirectory,isFile,isBlockDevice,\
         isCharacterDevice,isSymbolicLink,isFIFO,isSocket",
        None,
    ),
    (
        "JSON.stringify(made())",
        r#"{"dev":1,"mode":33188,"nlink":3,"uid":4,"gid":5,"rdev":6,"blksize":7,"ino":8,"size":9,"blocks":10,"atimeMs":11.5,"mtimeMs":12.5,"ctimeMs":13.5,"birthtimeMs":14.5}"#,
        None,
    ),
    (
        "JSON.stringify(new fs.Stats()) + new fs.Stats().isFile()",
        "{}false",
        None,
    ),
    (
        "kinds.map((n) => [s[n](), b[n](), fs.statSync('d')[n](), fs.lstatSync('d/link')[n]()]\
         .map(Number).join(''))",
        "1100,0010,0001,0000,0000,0000,0000",
        None,
    ),
    (
        "[s.size, s.blksize > 0, s.nlink, s.dev > 0, s.ino > 0, s.blocks >= 0, s.rdev]",
        "10,true,1,true,true,true,0",
        None,
    ),
    (
        "own(s).split(',').filter((n) => typeof s[n] !== 'number' || typeof b[n] !== 'bigint')",
        "",
        None,
    ),
    (
        "[b.mtimeMs === b.mtimeNs / 1000000n, b.mtime.getTime() === Number(b.mtimeMs), \
         b.ino === BigInt(s.ino), Math.floor(s.mtimeMs) === Number(b.mtimeMs)]",
        "true,true,true,true",
        None,
    ),
    (
        "own(list[0])",
        "name,parentPath,path,Symbol(type)",
        Some("name,parentPath,Symbol(type)"),
    ),
    (
        "own(fs.Dirent.prototype)",
        "constructor,isDirectory,isFile,isBlockDevice,isCharacterDevice,isSymbolicLink,isFIFO,isSocket",
        None,
    ),
    (
        "[list[0].constructor === fs.Dirent, fs.Dirent.name, fs.Dirent.length, \
         Object.keys(fs.Dirent.prototype).length]",
        "true,Dirent,3,0",
        None,
    ),
    (
        "list.map((d) => d.name + kinds.map((n) => Number(d[n]())).join(''))",
        "a.txt1000000,dir0100000,link0010000,s.sock0000100",
        None,
    ),
    (
        "(() => { const d = new fs.Dirent('n', 5, 'p'); \
         return [d.isSocket(), d.isFile(), d.name, d.parentPath, d.path]; })()",
        "true,false,n,p,p",
        Some("true,false,n,p,"),
    ),
    (
        "fs.Dirent('n')",
        "TypeError: Class constructor Dirent cannot be invoked without 'new'",
        None,
    ),
    (
        "inspect(list[1])",
        "Dirent { name: 'dir', parentPath: 'd', path: 'd', [Symbol(type)]: 2 }",
        Some("Dirent { name: 'dir', parentPath: 'd', Symbol(type): 2 }"),
    ),
];

#[test]
fn status_answers_and_directory_entries_are_objects_of_nodes_classes() {
    let root = tempfile::tempdir().expect("sandbox");
    let folder = root.path().join("d");
    std::fs::create_dir_all(folder.join("dir")).expect("directories");
    std::fs::write(folder.join("a.txt"), "text of a\n").expect("file");
    std::os::unix::fs::symlink("a.txt", folder.join("link")).expect("link");
    let _socket = std::os::unix::net::UnixListener::bind(folder.join("s.sock")).expect("socket");
    let calls = STATUS_ROWS.map(|(call, ..)| format!("() => {call}"));
    let source = format!(
        "const fs = require('fs'); const {{ inspect }} = require('util'); \
         const own = (o) => Reflect.ownKeys(o).map(String).join(); \
         const s = fs.statSync('d/a.txt'), b = fs.statSync('d/a.txt', {{ bigint: true }}); \
         const base = Object.getPrototypeOf(Object.getPrototypeOf(s)); \
         const made = () => new fs.Stats(1, 0o100644, 3, 4, 5, 6, 7, 8, 9, 10, 11.5, 12.5, 13.5, 14.5); \
         const list = fs.readdirSync('d', {{ withFileTypes: true }}).sort((x, y) => x.name < y.name ? -1 : 1); \
         const kinds = ['isFile', 'isDirectory', 'isSymbolicLink', 'isFIFO', 'isSocket', \
         'isBlockDevice', 'isCharacterDevice']; \
         for (const f of [{}]) {{ try {{ console.log(String(f())); }} \
         catch (e) {{ console.log(e.name + ': ' + e.message); }} }}",
        calls.join(", ")
    );
    for target in [NodeBuiltinTarget::Node22, NodeBuiltinTarget::Node24] {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.node_builtins = target;
        let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
            OrchestratorConfig::default(),
            runtime,
        )
        .expect("a target of its own");
        let output = run_on(
            &mut orchestrator,
            &source,
            root.path(),
            &[
                "vm_dispatch",
                "heap_allocate",
                "builtin",
                "console",
                "fs_read",
            ],
        )
        .expect("every row can be caught")
        .0;
        assert_eq!(output.len(), STATUS_ROWS.len());
        for (line, (call, node22, node24)) in output.iter().zip(STATUS_ROWS) {
            let expected = match node24 {
                Some(other) if target == NodeBuiltinTarget::Node24 => other,
                _ => node22,
            };
            assert_eq!(line, expected, "{target:?}: {call}");
        }
    }
}

/// `bigint` works in all three forms of a status call. The deferred `stat`,
/// but not `lstat`, knows `throwIfNoEntry` since Node 24.
#[test]
fn deferred_status_calls_take_bigint_and_no_missing_file() {
    let root = tempfile::tempdir().expect("sandbox");
    std::fs::write(root.path().join("a.txt"), "text of a\n").expect("file");
    for (target, stat, promised) in [
        (NodeBuiltinTarget::Node22, "ENOENT undefined", "ENOENT"),
        (NodeBuiltinTarget::Node24, "null undefined", "undefined"),
    ] {
        let mut runtime = RuntimeConfig::default();
        runtime.execution.node_builtins = target;
        let mut orchestrator = ExecutionOrchestrator::try_new_lab_with_runtime_config(
            OrchestratorConfig::default(),
            runtime,
        )
        .expect("a target of its own");
        let (output, _) = run_on(
            &mut orchestrator,
            "const fs = require('fs'); const big = { bigint: true }, quiet = { throwIfNoEntry: false }; \
             const code = (e) => e && e.code; \
             fs.stat('a.txt', big, (e, s) => { console.log(e, typeof s.size); \
             fs.stat('missing', quiet, (e, s) => { console.log(code(e), s); \
             fs.lstat('missing', quiet, (e, s) => { console.log(code(e), s); \
             fs.promises.lstat('a.txt', big).then((s) => { console.log(typeof s.size); \
             fs.promises.stat('missing', quiet).catch(code).then((s) => console.log(s)); }); }); }); });",
            root.path(),
            &[
                "vm_dispatch",
                "heap_allocate",
                "builtin",
                "console",
                "timer",
                "fs_read",
            ],
        )
        .expect("answers are delivered");
        assert_eq!(
            output,
            ["null bigint", stat, "ENOENT undefined", "bigint", promised],
            "{target:?}"
        );
    }
}

#[test]
fn a_directory_is_removed_only_when_asked_to() {
    let root = tempfile::tempdir().expect("sandbox");
    for directory in ["empty", "full"] {
        std::fs::create_dir(root.path().join(directory)).expect("directory");
    }
    std::fs::write(root.path().join("full/a.txt"), "a").expect("entry");
    let output = run(
        "const fs = require('fs'); \
         for (const name of ['empty', 'full']) { \
         for (const options of [undefined, { force: true }]) { \
         try { fs.rmSync(name, options); console.log('removed'); } \
         catch (e) { console.log(e.name, e.code, e.message, e.path, e instanceof Error); } } \
         console.log(fs.existsSync(name)); fs.rmSync(name, { recursive: true }); \
         console.log(fs.existsSync(name)); }",
        root.path(),
        &["fs_read", "fs_write"],
    )
    .expect("a refused removal can be caught");
    let refused = |name: &str| {
        format!(
            "SystemError ERR_FS_EISDIR Path is a directory: rm returned EISDIR \
             (is a directory) {name} {name} true"
        )
    };
    let expected: Vec<_> = ["empty", "full"]
        .into_iter()
        .flat_map(|name| [refused(name), refused(name), "true".into(), "false".into()])
        .collect();
    assert_eq!(output, expected);
}
