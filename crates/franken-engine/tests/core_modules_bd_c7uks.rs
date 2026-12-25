//! `constants`, `dns`, `http2`, `v8`, `worker_threads`, `cluster` and `vm` as
//! modules that a program can load (bd-c7uks), all of `module` (bd-9qapu), the classes
//! of `http` (bd-m7mgf), those of `zlib` (bd-bogmv), the ciphers of `crypto`
//! (bd-vmf1q) and its classes as streams (bd-mrxny), the globals that come
//! with `worker_threads` (bd-zf91j), and what everyday programs use of `util`
//! and `events` (bd-ltxwg). Packages such as `graceful-fs`, `koa`,
//! `axios`, `pino`, `@babel/core` and `express` load them on their way and used
//! to stop there.
//!
//! `fixtures/core_modules/*.cjs` use what each module answers here, and
//! `*.node.txt` is what Node v26.15.1 prints for the same files. The rest,
//! which needs threads, V8, HTTP/2 or a name lookup, must say so when it is
//! called and not before.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_dir(name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("{name}_{}_{nonce}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    dir
}

fn run(input: &Path, flags: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["run", "--extension-id", "core-modules", "--input"])
        .arg(input)
        .args(["--node-builtins", "node26"])
        .args(["--instruction-budget", "50000000"])
        .args(flags)
        .output()
        .expect("frankenctl starts")
}

fn printed(output: &Output, name: &str) -> String {
    assert!(
        output.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the report is JSON");
    // The report of `agent-sandbox` has the run's content inside its replay.
    let run = report
        .pointer("/replay/replay_input/unsigned_execution_content")
        .unwrap_or(&report);
    run["console_output"]
        .as_array()
        .expect("console output")
        .iter()
        .map(|entry| entry["message"].as_str().expect("a message"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Writes the files, runs the first one and returns what it printed.
fn prints(files: &[(&str, &str)], flags: &[&str]) -> String {
    let dir = temp_dir("fe_core_modules");
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("program file");
    }
    let root = dir.to_str().expect("a UTF-8 path");
    let mut all = vec!["--module-root", root];
    all.extend_from_slice(flags);
    printed(&run(&dir.join(files[0].0), &all), files[0].1)
}

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/core_modules")
        .join(name)
}

fn matches_node(name: &str) {
    prints_as_node(name, &run(&fixture(&format!("{name}.cjs")), &[]));
}

fn prints_as_node(name: &str, output: &Output) {
    let node = std::fs::read_to_string(fixture(&format!("{name}.node.txt"))).expect("Node's text");
    let engine = printed(output, name);
    let (node, engine): (Vec<_>, Vec<_>) = (node.lines().collect(), engine.lines().collect());
    let different: Vec<String> = (0..node.len().max(engine.len()))
        .filter(|&line| node.get(line) != engine.get(line))
        .map(|line| {
            format!(
                "{}: Node {:?}, engine {:?}",
                line + 1,
                node.get(line),
                engine.get(line)
            )
        })
        .collect();
    assert!(
        !node.is_empty() && different.is_empty(),
        "{name}: {} of {} lines\n{}",
        different.len(),
        node.len(),
        different.join("\n")
    );
}

/// An `error` event nobody listens to, and the limits of listeners.
#[test]
fn emitter_errors_and_limits_are_those_of_node() {
    matches_node("event_errors");
}

/// What a built-in converts by itself: the parts of `path.format`, the text of
/// `localeCompare`, encodings, certificates, the message of a cloned error.
#[test]
fn built_ins_convert_what_is_no_text() {
    matches_node("conversions");
}

/// `JSON.stringify` names the path that closes a circle.
#[test]
fn json_names_the_circle() {
    matches_node("json_cycles");
}

/// `util.types`, and keys, shared buffers and `arguments` in deep equality.
#[test]
fn util_tells_kinds_of_values_apart() {
    matches_node("util_types");
}

/// The system's errors by number, `util._extend`, and `util.promisify` of the
/// global timers before and after `timers` is loaded.
#[test]
fn util_knows_system_errors_and_promisified_timers() {
    matches_node("util_errors");
}

/// Node 22 still has the checks that later releases removed.
#[test]
fn removed_util_checks_depend_on_the_release() {
    let program = "const util = require('util');\n\
         const names = ['isBoolean', 'isBuffer', 'isNull', 'isNullOrUndefined', 'isNumber',\n\
           'isString', 'isSymbol', 'isUndefined', 'isRegExp', 'isObject', 'isDate', 'isError',\n\
           'isFunction', 'isPrimitive'];\n\
         const values = { true: true, null: null, undefined: undefined, 1: 1, s: 's',\n\
           symbol: Symbol('s'), regexp: /a/, object: {}, date: new Date(0), error: new Error('e'),\n\
           tagged: { [Symbol.toStringTag]: 'Error' }, function: () => {}, buffer: Buffer.alloc(1) };\n\
         console.log(names.filter((name) => name in util).length);\n\
         for (const [name, value] of Object.entries(values)) {\n\
           console.log(name, names.filter((check) => util[check]?.(value)).join());\n\
         }\n";
    let checks = "\
        true isBoolean,isPrimitive\n\
        null isNull,isNullOrUndefined,isPrimitive\n\
        undefined isNullOrUndefined,isUndefined,isPrimitive\n\
        s isString,isPrimitive\n\
        symbol isSymbol,isPrimitive\n\
        regexp isRegExp,isObject\n\
        object isObject\n\
        date isObject,isDate\n\
        error isObject,isError\n\
        tagged isObject,isError\n\
        function isFunction\n\
        buffer isBuffer,isObject";
    let input = temp_dir("fe_removed_util_checks").join("main.cjs");
    std::fs::write(&input, program).expect("program file");
    let answer = |release| {
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["run", "--extension-id", "core-modules", "--input"])
            .arg(&input)
            .args(["--node-builtins", release])
            .output()
            .expect("frankenctl starts");
        printed(&output, release)
    };
    let node22 = answer("node22");
    assert_eq!(node22, format!("14\n1 isNumber,isPrimitive\n{checks}"));
    let node26 = answer("node26");
    assert_eq!(node26.lines().next(), Some("0"), "{node26}");
}

#[test]
fn constants_are_those_of_node() {
    matches_node("constants");
}

#[test]
fn dns_answers_addresses_and_checks_arguments_like_node() {
    matches_node("dns");
}

#[test]
fn http2_has_the_tables_and_settings_of_node() {
    matches_node("http2");
}

#[test]
fn ciphers_and_one_shot_hashes_are_those_of_node() {
    matches_node("ciphers");
}

/// No hash, cipher or signature was a stream, so `file.pipe(createHash(…))`
/// and every upload that computes a checksum on its way stopped.
#[test]
fn hashes_ciphers_and_signatures_are_streams_as_in_node() {
    matches_node("crypto_streams");
}

/// A program that uses a hash without `stream` in sight has all of it, and one
/// that only calls `update` and `digest` does not pay for loading it.
#[test]
fn a_hash_becomes_a_stream_when_it_is_used_as_one() {
    let instructions = |source: &str, wanted: &str| {
        let program = temp_dir("fe_lazy_hash").join("main.cjs");
        std::fs::write(&program, source).expect("program");
        let output = run(&program, &[]);
        assert_eq!(printed(&output, source), wanted);
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("a report");
        report["instructions_executed"].as_u64().expect("a count")
    };
    const DIGEST: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let plain = instructions(
        "console.log(require('crypto').createHash('sha256').update('abc').digest('hex'));",
        DIGEST,
    );
    assert!(plain < 100, "{plain} instructions for one digest");
    let stream = instructions(
        "const h = require('crypto').createHash('sha256').setEncoding('hex');\n\
         h.on('data', console.log); h.write('ab'); h.end('c');",
        DIGEST,
    );
    assert!(stream > plain * 10, "{stream} instructions for a stream");
}

#[test]
fn a_file_is_hashed_and_encrypted_on_its_way() {
    let root = temp_dir("fe_piped_file");
    std::fs::write(root.join("in.txt"), "a line of text\n".repeat(10_000)).expect("file");
    let program = root.join("main.js");
    std::fs::write(
        &program,
        "const fs = require('fs'), crypto = require('crypto'), { pipeline } = require('stream/promises');\n\
         const key = Buffer.alloc(32, 1), iv = Buffer.alloc(16, 2);\n\
         const digest = (name) => crypto.createHash('sha256').update(fs.readFileSync(name)).digest('hex');\n\
         fs.createReadStream('in.txt').pipe(crypto.createHash('sha256').setEncoding('hex'))\n\
           .on('data', (hex) => console.log(hex === digest('in.txt'), hex));\n\
         (async () => {\n\
           await pipeline(fs.createReadStream('in.txt'), crypto.createCipheriv('aes-256-cbc', key, iv), fs.createWriteStream('out.bin'));\n\
           console.log(fs.statSync('out.bin').size, digest('out.bin'));\n\
           await pipeline(fs.createReadStream('out.bin'), crypto.createDecipheriv('aes-256-cbc', key, iv), fs.createWriteStream('back.txt'));\n\
           console.log(digest('back.txt') === digest('in.txt'));\n\
         })();",
    )
    .expect("program");
    let output = sandboxed(
        &program,
        &[
            "builtin",
            "console",
            "module_load",
            "fs_read",
            "fs_write",
            "timer",
        ],
        serde_json::json!({"host_io_root": root}),
    );
    // What Node 26.15.1 prints for the same program and file.
    assert_eq!(
        printed(&output, "a piped file"),
        concat!(
            "true b8452d2ecceb1d060ff9476149a9b6e3eaa2c909cd0c752a8203f3816bbcad9c\n",
            "150016 cd4d498ac1ac44de9e3bdf65ba655e4c692bb5b51df2366d50d1e063d375178c\n",
            "true"
        )
    );
}

#[test]
fn v8_answers_what_needs_no_v8() {
    matches_node("v8");
}

/// `require('vm')` worked in the program's own first file only, so `jsdom` and
/// `jsonpath-plus` stopped while they loaded. What runs code still refuses, in
/// a package as in the first file.
#[test]
fn vm_loads_in_every_file_and_runs_no_code() {
    matches_node("vm");
    let files = [
        (
            "main.cjs",
            "const vm = require('vm'), jsonpath = require('./lib.cjs');\n\
             console.log(jsonpath.vm === vm, jsonpath.find([1, 2, 3], 'x > 1'));\n\
             import('./lib.mjs').then((lib) => console.log(lib.same(vm), lib.names));",
        ),
        (
            "lib.cjs",
            "const vm = require('node:vm');\n\
             exports.vm = vm;\n\
             exports.find = (list, filter) => {\n\
               const tried = [() => new vm.Script(filter), () => vm.createContext({ list }),\n\
                 () => vm.runInNewContext(filter, { x: 1 }), () => vm.runInThisContext(filter),\n\
                 () => vm.compileFunction(filter)];\n\
               return tried.map((run) => { try { run(); return 'ran'; } catch (error) { return error.name; } }).join();\n\
             };",
        ),
        (
            "lib.mjs",
            "import vm, { Script, constants } from 'node:vm';\n\
             export const same = (other) => other === vm && Script === vm.Script;\n\
             export const names = Object.keys(constants).length;",
        ),
    ];
    assert_eq!(
        prints(&files, &[]),
        "true EvalError,EvalError,EvalError,EvalError,EvalError\ntrue 2"
    );
}

#[test]
fn ports_and_broadcast_channels_work_on_one_thread() {
    matches_node("worker_threads");
}

#[test]
fn module_lists_the_core_modules_of_node() {
    matches_node("module");
}

#[test]
fn http_has_the_classes_and_tables_of_node() {
    matches_node("http");
}

#[test]
fn zlib_checks_options_and_input_like_node() {
    matches_node("zlib");
}

#[test]
fn zlib_streams_work_like_those_of_node() {
    matches_node("zlib_streams");
}

/// Which bytes and which seeds `zlib.crc32` takes, and what it answers for
/// every UTF-16 unit and for texts and buffers cut at any place.
#[test]
fn a_checksum_is_that_of_node() {
    matches_node("crc32");
}

#[test]
fn ports_events_and_navigator_are_globals() {
    matches_node("message_globals");
}

/// Runs the program with the listed grants under `agent-sandbox`.
fn sandboxed(program: &Path, grants: &[&str], settings: serde_json::Value) -> Output {
    let grants: Vec<_> = grants
        .iter()
        .map(|tag| serde_json::json!({"tool_name": tag, "capability_tag": tag}))
        .collect();
    let mut policy = serde_json::json!({
        "schema_version": "franken-engine.agent-sandbox-manifest.v1",
        "agent_id": "core-modules",
        "tool_grants": grants,
    });
    for (name, value) in settings.as_object().expect("settings") {
        policy[name] = value.clone();
    }
    let manifest = temp_dir("fe_core_module_policy").join("manifest.json");
    std::fs::write(&manifest, policy.to_string()).expect("manifest");
    Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .arg("agent-sandbox")
        .arg("--manifest")
        .arg(&manifest)
        .arg("--input")
        .arg(program)
        .args(["--instruction-budget", "50000000"])
        .output()
        .expect("frankenctl starts")
}

/// A server and its client over the loopback interface: a response class of the
/// program, streams in both directions, `HEAD`, cookies, a late answer and a
/// connection that the server drops.
#[test]
fn an_http_server_answers_as_under_node() {
    // No address that a program can reach is allowed. Its own server needs none.
    let output = sandboxed(
        &fixture("http_server.cjs"),
        &[
            "builtin",
            "console",
            "module_load",
            "timer",
            "network_egress",
        ],
        serde_json::json!({"network_allowlist": ["127.0.0.1:9"]}),
    );
    prints_as_node("http_server", &output);
}

/// `fs-extra`, `globby` and `path-scurry` take these from `fs` while they load.
#[test]
fn realpath_has_its_native_form() {
    let root = temp_dir("fe_realpath_native");
    std::fs::create_dir(root.join("real")).expect("folder");
    std::fs::write(root.join("real/a.txt"), "a").expect("file");
    std::os::unix::fs::symlink("real", root.join("link")).expect("link");
    let program = root.join("main.js");
    std::fs::write(
        &program,
        "const fs = require('fs');\n\
         const same = (path) => fs.realpathSync.native(path) === fs.realpathSync(path) && path.endsWith('a.txt');\n\
         console.log(same('link/a.txt'), fs.realpathSync.native('link/a.txt').endsWith('real/a.txt'));\n\
         try { fs.realpathSync.native('missing'); } catch (error) { console.log(error.code); }\n\
         fs.realpath.native('link/a.txt', (error, path) => console.log(error, path === fs.realpathSync('real/a.txt')));\n\
         fs.realpath.native('missing', (error) => console.log(error.code));\n\
         console.log(Object.keys(fs.realpath).join(), fs.realpathSync.native.length, fs.realpath.native.length);",
    )
    .expect("program");
    let output = sandboxed(
        &program,
        &["builtin", "console", "module_load", "fs_read"],
        serde_json::json!({"host_io_root": root}),
    );
    assert_eq!(
        printed(&output, "realpath.native"),
        "true true\nENOENT\nnative 2 3\nnull true\nENOENT"
    );
}

/// A sandboxed program finds the files beside itself by `__dirname`,
/// `require.resolve` and `import.meta.url`, which give host paths, while the
/// file functions see its folder as `/`. The bad paths are from Node 26.15.1.
#[test]
fn a_sandboxed_program_opens_the_files_beside_itself_bd_tbnyw() {
    let root = temp_dir("fe_beside");
    std::fs::create_dir(root.join("data")).expect("folder");
    std::fs::write(root.join("data/x.txt"), "hello").expect("file");
    std::fs::write(root.join("lib.js"), "module.exports = 1;").expect("library");
    let outside = temp_dir("fe_beside_outside");
    std::fs::write(outside.join("y.txt"), "outside").expect("outside file");
    let grants = [
        "builtin",
        "console",
        "module_load",
        "fs_read",
        "fs_write",
        "timer",
    ];
    let run = |name: &str, source: &str| {
        let program = root.join(name);
        std::fs::write(&program, source).expect("program");
        let output = sandboxed(&program, &grants, serde_json::json!({"host_io_root": root}));
        printed(&output, name)
    };
    let source = r#"
const fs = require('fs'), path = require('path'), { pathToFileURL } = require('url');
const beside = path.join(__dirname, 'data/x.txt');
const url = pathToFileURL(beside);
for (const file of ['data/x.txt', '/data/x.txt', beside, url]) {
  console.log(fs.readFileSync(file, 'utf8'), fs.existsSync(file), fs.statSync(file).size);
}
console.log(fs.readFileSync(require.resolve('./lib.js'), 'utf8').length);
console.log(fs.realpathSync(__filename) === __filename, fs.realpathSync('main.js'));
const out = path.join(__dirname, 'out');
console.log(fs.mkdirSync(path.join(out, 'in/ner'), { recursive: true }) === out);
console.log(fs.mkdirSync(out, { recursive: true }));
fs.rmSync(path.join(out, 'in'), { recursive: true });
fs.writeFileSync(path.join(out, 'one.txt'), 'one');
fs.copyFileSync(pathToFileURL(path.join(out, 'one.txt')), new URL('out/two.txt', pathToFileURL(__filename)));
console.log(fs.readdirSync('/out').join(), fs.readdirSync('/').sort().join());
const bad = (f) => { try { console.log(f()); } catch (e) { console.log(e.name, e.code, e.message); } };
bad(() => fs.readFileSync(OUTSIDE));
bad(() => fs.readFileSync());
bad(() => fs.renameSync('a', {}));
bad(() => fs.statSync(new URL('http://a/b')));
bad(() => fs.statSync(new URL('file://a/b')));
bad(() => fs.statSync(new URL('file:///a%2Fb')));
bad(() => fs.statSync('a\0b'));
bad(() => fs.statSync(''));
bad(() => [undefined, null, 5, {}, '', 'a\0b', new URL('http://a/b')].map(fs.existsSync).join());
fs.readFile(url, 'utf8', (error, text) => {
  console.log('callback', error, text);
  fs.promises.readFile(url, 'utf8').then((text) => {
    console.log('promise', text);
    fs.mkdir('later/on', { recursive: true }, (error, first) => console.log(error, first));
  });
});
"#;
    let outside_file = format!("{:?}", outside.join("y.txt"));
    let expected = format!(
        "hello true 5\nhello true 5\nhello true 5\nhello true 5\n19\ntrue /main.js\n\
         true\nundefined\n\
         one.txt,two.txt data,lib.js,main.js,out\n\
         Error ENOENT ENOENT: no such file or directory, open '{}'\n\
         TypeError ERR_INVALID_ARG_TYPE The \"path\" argument must be of type string or an \
         instance of Buffer or URL. Received undefined\n\
         TypeError ERR_INVALID_ARG_TYPE The \"newPath\" argument must be of type string or an \
         instance of Buffer or URL. Received an instance of Object\n\
         TypeError ERR_INVALID_URL_SCHEME The URL must be of scheme file\n\
         TypeError ERR_INVALID_FILE_URL_HOST File URL host must be \"localhost\" or empty on linux\n\
         TypeError ERR_INVALID_FILE_URL_PATH File URL path must not include encoded / characters\n\
         TypeError ERR_INVALID_ARG_VALUE The argument 'path' must be a string, Uint8Array, or URL \
         without null bytes. Received 'a\\x00b'\n\
         Error ENOENT ENOENT: no such file or directory, stat ''\n\
         false,false,false,false,false,false,false\n\
         callback null hello\npromise hello\nnull later",
        outside.join("y.txt").display()
    );
    assert_eq!(
        run("main.js", &source.replace("OUTSIDE", &outside_file)),
        expected
    );
    assert_eq!(
        std::fs::read_to_string(root.join("out/two.txt")).expect("written"),
        "one"
    );

    let module = "import fs from 'node:fs';\n\
        import { fileURLToPath } from 'node:url';\n\
        const file = new URL('./data/x.txt', import.meta.url);\n\
        console.log(fs.readFileSync(file, 'utf8'), fs.readFileSync(fileURLToPath(file), 'utf8'));\n\
        console.log(fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url));";
    assert_eq!(run("main.mjs", module), "hello hello\ntrue");
}

/// Express takes its `app` function for an emitter this way.
#[test]
fn a_function_with_the_methods_of_an_emitter_is_one() {
    let program = r#"
const EventEmitter = require('events');
const app = function app() { return 'called'; };
Object.assign(app, { extra: 1 });
for (const key of Object.getOwnPropertyNames(EventEmitter.prototype)) {
  if (key !== 'constructor') app[key] = EventEmitter.prototype[key];
}
const seen = [];
console.log(app.on('mount', function (value) { seen.push(this === app, value); }) === app);
console.log(app.once('mount', function () { seen.push('once', this === app); }) === app);
console.log(app.emit('mount', 5), app.emit('mount', 6), app.emit('nothing'), seen.join());
console.log(app.listenerCount('mount'), app.eventNames().join(), app(), app.name, app.extra);
class Hub { static start() { return this.emit('start', 'up'); } }
Object.setPrototypeOf(Hub, EventEmitter.prototype);
Hub.on('start', function (word) { console.log(word, this === Hub); });
console.log(Hub.start(), app.removeAllListeners() === app, app.listenerCount('mount'));
try { app.emit('error', new Error('unheard')); } catch (error) { console.log(error.message); }
try { app.on.call(5, 'x', () => {}); } catch (error) { console.log(error.name); }
"#;
    assert_eq!(
        prints(&[("main.cjs", program)], &[]),
        "true\ntrue\ntrue true false true,5,once,true,true,6\n1 mount called app 1\n\
         up true\ntrue true 0\nunheard\nTypeError"
    );
}

/// Node 22 leaves out the names that need the prefix, Node 24 lists them, and
/// Node 26 has no `_stream_*` files any more.
#[test]
fn the_list_of_core_modules_follows_the_selected_release() {
    let program = "import { builtinModules as all, isBuiltin } from 'module';\n\
        console.log(all.length, all.includes('_stream_wrap'), all.includes('node:test'), \
        all.includes('node:ffi'), isBuiltin('node:test'), isBuiltin('test'));";
    for (release, expected) in [
        ("node22", "68 true false false true false"),
        ("node24", "72 true true false true false"),
        ("node26", "67 false true true true false"),
    ] {
        let dir = temp_dir("fe_core_module_names");
        std::fs::write(dir.join("main.mjs"), program).expect("program file");
        let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
            .args(["run", "--extension-id", "core-modules", "--input"])
            .arg(dir.join("main.mjs"))
            .arg("--module-root")
            .arg(&dir)
            .args(["--node-builtins", release])
            .output()
            .expect("frankenctl starts");
        assert_eq!(printed(&output, release), expected, "{release}");
    }
}

const MODULES: [&str; 11] = [
    "constants",
    "dns",
    "dns/promises",
    "http",
    "http2",
    "module",
    "v8",
    "worker_threads",
    "cluster",
    "vm",
    "zlib",
];

#[test]
fn every_way_to_load_a_module_gives_the_same_object() {
    for module in MODULES {
        let kind = if module == "module" {
            "function"
        } else {
            "object"
        };
        let commonjs = format!(
            "const literal = require('{module}'); const load = require;\n\
             const same = [literal === require('node:{module}'), literal === load('{module}'), literal === require('./child.cjs')];\n\
             import('{module}').then((namespace) => console.log(typeof literal, same.join(), namespace.default === literal));"
        );
        let child = format!("module.exports = require('node:{module}');");
        let files = [
            ("main.cjs", commonjs.as_str()),
            ("child.cjs", child.as_str()),
        ];
        assert_eq!(
            prints(&files, &[]),
            format!("{kind} true,true,true true"),
            "{module}"
        );

        // Every named export is one, and no enumerable property lacks a name.
        let esm = format!(
            "import module, * as namespace from 'node:{module}';\n\
             const names = Object.keys(namespace).filter((name) => name !== 'default');\n\
             const missing = Object.keys(module).filter((name) => !names.includes(name) && !name.startsWith('_'));\n\
             console.log(names.length > 5, names.filter((name) => namespace[name] !== module[name] || !(name in module)).join(), missing.join());"
        );
        assert_eq!(prints(&[("main.mjs", &esm)], &[]), "true  ", "{module}");
    }
}

/// Loading is not enough: what cannot work must fail where it is used, with
/// an error that a program can catch.
#[test]
fn what_the_engine_lacks_fails_when_it_is_called() {
    let program = r#"
const failure = (use) => { try { use(); return 'nothing thrown'; } catch (e) { return `${e.name} ${e.code}`; } };
const dns = require('dns'), http2 = require('http2'), v8 = require('v8');
const { Worker } = require('worker_threads');
console.log(failure(() => new Worker('./child.cjs')));
console.log(failure(() => http2.connect('http://localhost')));
console.log(failure(() => http2.createServer()));
console.log(failure(() => v8.serialize({})));
console.log(failure(() => v8.getHeapStatistics()));
const Module = require('module');
console.log(failure(() => new Module('x')._compile('1', 'x')));
console.log(failure(() => Module._load('./child.cjs')));
console.log(failure(() => Module.registerHooks({})));
console.log(failure(() => Module._extensions['.js'](module, 'x')));
dns.lookup('example.com', (e, address) => console.log('lookup', e.code, e.syscall, e.hostname, address));
dns.promises.resolve4('example.com').catch((e) => console.log('resolve4', e.code, e.syscall, e.hostname));
dns.lookup('localhost', (e, address, family) => console.log('localhost', e, address, family));
"#;
    let mut lines: Vec<String> = prints(&[("main.cjs", program)], &[])
        .lines()
        .map(str::to_string)
        .collect();
    let questions = lines.split_off(9);
    for line in &lines {
        assert!(
            line.starts_with("Error ERR_") || line.starts_with("TypeError ERR_"),
            "{line}"
        );
    }
    for expected in [
        "lookup ENOTIMP getaddrinfo example.com undefined",
        "resolve4 ENOTIMP queryA example.com",
        "localhost null 127.0.0.1 4",
    ] {
        assert!(
            questions.iter().any(|line| line == expected),
            "{questions:?}"
        );
    }
    assert_eq!(questions.len(), 3, "{questions:?}");
}

/// The value of an environment variable that the operator calls a credential
/// must not reach the console through one of these modules. The same programs
/// print a text that is not protected.
#[test]
fn a_protected_value_stays_protected_on_its_way_through() {
    const WAYS: [(&str, &str); 10] = [
        (
            "port",
            "const { port1, port2 } = new (require('worker_threads').MessageChannel)();\n\
             port2.on('message', (m) => { console.log(m.text); port2.close(); }); port1.postMessage({ text });",
        ),
        (
            "received from a port",
            "const w = require('worker_threads'), c = new w.MessageChannel();\n\
             c.port1.postMessage([text]); console.log(w.receiveMessageOnPort(c.port2).message[0]);",
        ),
        (
            "broadcast",
            "const { BroadcastChannel } = require('worker_threads');\n\
             const a = new BroadcastChannel('n'), b = new BroadcastChannel('n');\n\
             b.onmessage = (e) => { console.log(e.data); a.close(); b.close(); }; a.postMessage(text);",
        ),
        (
            "environment data",
            "const w = require('worker_threads'); w.setEnvironmentData('k', text); console.log(w.getEnvironmentData('k'));",
        ),
        (
            "lookup",
            "require('dns').lookup(text, (e, address) => console.log(address));",
        ),
        (
            "awaited lookup",
            "require('dns').promises.lookup(text).then((found) => console.log(found.address));",
        ),
        (
            "header of an outgoing message",
            "const m = new (require('http').OutgoingMessage)(); m.setHeader('X', text); console.log(m.getHeader('x'));",
        ),
        (
            "header of an incoming message",
            "const m = new (require('http').IncomingMessage)(null);\n\
             m._addHeaderLines(['X', text], 2); console.log(m.headers.x);",
        ),
        (
            "zlib stream",
            "const z = require('zlib'), s = z.createGzip(), parts = [];\n\
             s.on('data', (part) => parts.push(part));\n\
             s.on('end', () => console.log(z.gunzipSync(Buffer.concat(parts)).toString())); s.end(text);",
        ),
        (
            "message event",
            "console.log(new MessageEvent('x', { data: [text] }).data[0]);",
        ),
    ];
    let dir = temp_dir("fe_core_module_labels");
    for (name, way) in WAYS {
        for (value, protected) in [("process.env.ADDRESS", true), ("'10.47.11.3'", false)] {
            let program = dir.join("program.js");
            std::fs::write(&program, format!("const text = {value};\n{way}")).expect("program");
            let output = sandboxed(
                &program,
                &["builtin", "console", "module_load", "timer", "env_read"],
                serde_json::json!({
                    "environment": {"ADDRESS": "10.47.11.3"},
                    "metadata": {"ifc.file_read_class": "credential"},
                }),
            );
            let error = String::from_utf8_lossy(&output.stderr);
            if protected {
                assert_eq!(output.status.code(), Some(2), "{name}: {error}");
                assert!(
                    error.contains("capability denied: console:log:confidentiality"),
                    "{name}: {error}"
                );
                assert!(!error.contains("10.47"), "{name}: {error}");
            } else {
                assert_eq!(printed(&output, name), "10.47.11.3", "{name}");
            }
        }
    }
}
