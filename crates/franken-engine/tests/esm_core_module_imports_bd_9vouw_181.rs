#![forbid(unsafe_code)]

//! bd-9vouw.181: ES module imports of Node core modules whose `require`
//! aliases lowering recognizes (path, os, url, querystring, util, zlib,
//! crypto, timers, events), and the path module object for the `require`
//! forms the path facade does not recognize. Before, such an import loaded
//! nothing at run time and its opaque result was TopSecret, so no program
//! that printed anything derived from it ran. The original fixtures use Node
//! v22.2.0 output captured for the same file trees; refusals are planted
//! negatives. The ordinary native import fixtures additionally exercise the
//! engine's runtime provider identity and authority contracts.

use std::path::Path;

use frankenengine_engine::ast::ParseGoal;
use frankenengine_engine::baseline_interpreter::LaneChoice;
use frankenengine_engine::execution_orchestrator::LabFixtureExecutionOrchestratorExt as _;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig,
};
use frankenengine_extension_host::host_io::{
    HostIoCapability, HostIoError, HostIoOutcome, HostIoProvider, HostIoRequest, HostIoResponse,
};

/// Runs `app.mjs` as an ES module, or `app.cjs` as Node runs a CommonJS
/// entry.
fn run(root: &Path, lane: LaneChoice) -> Result<Vec<String>, String> {
    run_with_capabilities(root, lane, &["module_load", "builtin", "timer"])
}

fn run_with_capabilities(
    root: &Path,
    lane: LaneChoice,
    capabilities: &[&str],
) -> Result<Vec<String>, String> {
    let commonjs = root.join("app.cjs").is_file();
    let entry = root.join(if commonjs { "app.cjs" } else { "app.mjs" });
    let package = ExtensionPackage {
        extension_id: "esm-core-imports".to_string(),
        source: std::fs::read_to_string(&entry).expect("entry source"),
        source_file: Some(entry.display().to_string()),
        module_root: Some(root.display().to_string()),
        capabilities: capabilities
            .iter()
            .map(|grant| (*grant).to_string())
            .collect(),
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    ExecutionOrchestrator::new(OrchestratorConfig {
        force_lane: Some(lane),
        parse_goal: if commonjs {
            ParseGoal::Script
        } else {
            ParseGoal::Module
        },
        commonjs_entry: commonjs,
        ..OrchestratorConfig::default()
    })
    .execute(&package)
    .map(|result| {
        result
            .console_output
            .into_iter()
            .map(|line| line.message)
            .collect()
    })
    .map_err(|error| error.to_string())
}

fn with_tree<T>(files: &[(&str, &str)], check: impl Fn(&Path) -> T) -> T {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "bd_9vouw_181_esm_{}_{nonce}_{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent module root");
    for (name, source) in files {
        std::fs::write(root.join(name), source).expect("fixture file");
    }
    check(&root)
}

fn assert_output(files: &[(&str, &str)], expected: &[&str]) {
    with_tree(files, |root| {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let actual = run(root, lane).unwrap_or_else(|error| panic!("{lane:?}: {error}"));
            assert_eq!(actual, expected, "{lane:?}");
        }
    });
}

fn assert_refused(files: &[(&str, &str)], diagnostic: &str) {
    with_tree(files, |root| {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let error = run(root, lane).expect_err("the program must be refused");
            assert!(error.contains(diagnostic), "{lane:?}: {error}");
        }
    });
}

/// Run a standalone entry with neither filesystem nor loader capabilities.
/// Answers every request for random bytes, which the host would.
#[derive(Debug)]
struct FixedEntropy;

impl HostIoProvider for FixedEntropy {
    fn name(&self) -> &str {
        "fixed-entropy"
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        match request {
            HostIoRequest::RandomRead { byte_len }
                if granted.contains(&HostIoCapability::RandomRead) =>
            {
                Ok(HostIoResponse::RandomRead {
                    bytes: vec![0xA5; *byte_len as usize],
                })
            }
            other => Err(HostIoError::Denied {
                reason: format!("unexpected request {other:?}"),
            }),
        }
    }
}

fn standalone(source: &str, lane: LaneChoice) -> Result<Vec<String>, String> {
    standalone_with(source, lane, &[])
}

fn standalone_with(source: &str, lane: LaneChoice, extra: &[&str]) -> Result<Vec<String>, String> {
    let package = ExtensionPackage {
        extension_id: "inline-esm-namespace".to_string(),
        source: source.to_string(),
        source_file: None,
        module_root: None,
        capabilities: [
            "vm_dispatch",
            "heap_allocate",
            "builtin",
            "console",
            "timer",
        ]
        .iter()
        .chain(extra)
        .map(|tag| (*tag).to_string())
        .collect(),
        version: "1.0.0".to_string(),
        metadata: Default::default(),
    };
    let mut orchestrator = ExecutionOrchestrator::new(OrchestratorConfig {
        force_lane: Some(lane),
        parse_goal: ParseGoal::Module,
        ..OrchestratorConfig::default()
    });
    if extra.contains(&"random_read") {
        orchestrator.set_host_io(std::sync::Arc::new(FixedEntropy), None);
    }
    orchestrator
        .execute(&package)
        .map(|result| {
            result
                .console_output
                .into_iter()
                .map(|line| line.message)
                .collect()
        })
        .map_err(|error| error.to_string())
}

#[test]
fn standalone_namespaces_snapshot_named_exports_without_a_module_loader() -> Result<(), String> {
    // Both lanes run without module_load or filesystem authority. Exercise
    // source facades, callable exports, private builtins, and lazy providers.
    // Only stream/web is loaded as a module, which takes module_load.
    for (name, member) in [
        ("assert", "ok"),
        ("assert/strict", "ok"),
        ("buffer", "Buffer"),
        ("crypto", "createHash"),
        ("diagnostics_channel", "channel"),
        ("events", "EventEmitter"),
        ("os", "platform"),
        ("path", "join"),
        ("path/posix", "join"),
        ("path/win32", "join"),
        ("perf_hooks", "performance"),
        ("punycode", "toASCII"),
        ("querystring", "parse"),
        ("readline", "createInterface"),
        ("readline/promises", "createInterface"),
        ("stream", "Readable"),
        ("stream/consumers", "text"),
        ("stream/promises", "pipeline"),
        ("stream/web", "ReadableStream"),
        ("string_decoder", "StringDecoder"),
        ("timers", "setInterval"),
        ("timers/promises", "setTimeout"),
        ("tty", "isatty"),
        ("url", "URL"),
        ("util", "format"),
        ("util/types", "isSet"),
        ("zlib", "gzipSync"),
    ] {
        let source = format!(
            r#"
import first, * as ns from "node:{name}";
import * as other from "{name}";
import {{ {member} as call }} from "node:{name}";
console.log(ns.default===first,ns===other,ns!==first,ns.{member}===call,first.{member}===call);
console.log(Object.getPrototypeOf(ns)===null,Object.isExtensible(ns),
  Object.prototype.toString.call(ns),Reflect.set(ns,"{member}",0),typeof ns.{member});
"#
        );
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            let extra: &[&str] = if name == "stream/web" {
                let refused = standalone(&source, lane).expect_err("a load without authority");
                assert!(refused.contains("module_load"), "{lane:?}: {refused}");
                &["module_load"]
            } else {
                &[]
            };
            let actual = standalone_with(&source, lane, extra)
                .map_err(|error| format!("{name} on {lane:?} failed with {error}"))?;
            let expected = if name == "perf_hooks" {
                "true false [object Module] false object"
            } else {
                "true false [object Module] false function"
            };
            assert_eq!(
                actual,
                ["true true true true true", expected],
                "{name} on {lane:?}"
            );
        }
    }
    Ok(())
}

#[test]
fn standalone_namespace_descriptors_and_aliases_follow_their_provider() {
    let probes: &[(&str, &[&str])] = &[
        (
            r#"
import first,* as x from "node:querystring";import {parse} from "querystring";import * as y from "querystring";
const d=Object.getOwnPropertyDescriptor(x,"parse");
const t=Object.getOwnPropertyDescriptor(x,Symbol.toStringTag);
console.log(d.value===parse,d.enumerable,d.configurable,d.writable, t.value,t.enumerable,t.configurable,t.writable);
const marker=()=>7;
first.parse=marker;
first.guestAdded=marker;
console.log(x===y,parse===x.parse,x.default.parse===marker, "guestAdded" in x,typeof parse("a=b").a);
console.log(Reflect.set(x,"parse",marker),Reflect.deleteProperty(x,"parse"),Reflect.defineProperty(x,"parse",{value:marker}),Reflect.defineProperty(x,"parse",{value:parse}));
console.log(Object.isSealed(x),Object.isFrozen(x),Reflect.setPrototypeOf(x,null),Reflect.setPrototypeOf(x,{}));
const names=Object.getOwnPropertyNames(x);console.log(names.join()===names.slice().sort().join(),names.includes("default"),Object.getOwnPropertySymbols(x).length);
"#,
            &[
                "true true false true Module false false false",
                "true true true false string",
                "false false false true",
                "true false true false",
                "true true 1",
            ],
        ),
        (
            r#"
import a,* as x from "node:path";
import b,* as y from "path/posix";import * as z from "path";
console.log(a===b,x===z,x!==y,x.default===y.default,x.join===y.join,x.default===a,y.default===b);
"#,
            &["true true true true true true true"],
        ),
        (
            r#"
import * as p from "node:os"; import o from "os"; import {platform as plat} from "os";
const old=plat();o.platform=()=>"guest";
console.log(p.default===o,p.platform===plat,p.platform()===old,plat()===old,p.default.platform());
"#,
            &["true true true true guest"],
        ),
        (
            r#"
export * as types from 'util/types'; import * as t from 'node:util/types';console.log(typeof t.default,t.default!==t,typeof t.isSet);
"#,
            &["object true function"],
        ),
    ];
    for &(source, expected) in probes {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            assert_eq!(
                standalone(source, lane).unwrap(),
                expected,
                "{lane:?} {source}"
            );
        }
    }
}

/// Default and namespace imports of path call its members and read its constants.
#[test]
fn path_default_and_namespace_imports() {
    assert_output(
        &[(
            "app.mjs",
            "import path from 'node:path';\nimport * as posix from 'path';\nconsole.log(path.join('a', 'b', '../c'), path.basename('/x/y.js', '.js'), path.sep, posix.extname('f.ts'));\n",
        )],
        &["a/c y / .ts"],
    );
}

/// bd-9vouw.300: a module-level `const path = require('path')` that a
/// function, an arrow or a method reads (picomatch, every package that uses
/// `path` inside its functions). With no use outside functions the alias
/// stayed a runtime `require('path')`, which finds no module; with one, the
/// facade claimed the alias and the function read an unbound `path`.
#[test]
fn path_alias_read_inside_functions() {
    assert_output(
        &[
            (
                "lib.cjs",
                r#"'use strict';
const path = require('path');
const SEP = path.sep;
function base(x) { return path.basename(x, '.js'); }
const isWin = () => path.sep === '\\';
class P { dir(x) { return path.dirname(x); } }
module.exports = { SEP, base, isWin, dir: (x) => new P().dir(x) };
"#,
            ),
            (
                "app.cjs",
                r#"const lib = require('./lib.cjs');
const path = require('path');
function joined(a, b) { return path.join(a, '..', b); }
console.log(lib.SEP, lib.base('/a/b.js'), lib.isWin(), lib.dir('/q/r/s.txt'), joined('x/y', 'z'));
"#,
            ),
        ],
        &["/ b false /q/r x/z"],
    );
}

/// EventEmitter as the default export and as a named import, including a subclass.
#[test]
fn events_default_and_named_imports() {
    assert_output(
        &[(
            "app.mjs",
            "import EventEmitter from 'events';\nimport { EventEmitter as Named } from 'node:events';\nclass Bus extends Named {}\nconst e = new EventEmitter();\ne.on('x', (v) => console.log('got', v));\ne.emit('x', 3);\nconst b = new Bus();\nb.on('y', (v) => console.log('bus', v));\nb.emit('y', 4);\n",
        )],
        &["got 3", "bus 4"],
    );
}

/// An imported name the program never uses does not keep the used one from working.
#[test]
fn unused_named_import_does_not_block_the_others() {
    assert_output(
        &[(
            "app.mjs",
            "import { once, EventEmitter } from 'node:events';\nconst e = new EventEmitter();\ne.on('x', (v) => console.log('got', v));\ne.emit('x', 5);\n",
        )],
        &["got 5"],
    );
}

/// util members through named and default imports.
#[test]
fn util_named_and_default_imports() {
    assert_output(
        &[(
            "app.mjs",
            "import util, { format, inspect } from 'node:util';\nconsole.log(format('%s=%d', 'a', 1), inspect({ a: [1, 2] }), util.format('%s!', 'hi'));\n",
        )],
        &["a=1 { a: [ 1, 2 ] } hi!"],
    );
}

/// The other pure core modules with recognized member calls.
#[test]
fn os_url_querystring_crypto_imports() {
    assert_output(
        &[(
            "app.mjs",
            "import os from 'node:os';\nimport { fileURLToPath } from 'node:url';\nimport qs from 'querystring';\nimport crypto from 'node:crypto';\nconsole.log(typeof os.EOL, fileURLToPath('file:///a/b'), qs.stringify({ a: 1, b: 'x y' }), crypto.createHash('sha256').update('a').digest('hex').slice(0, 8));\n",
        )],
        &["string /a/b a=1&b=x%20y ca978112"],
    );
}

/// A default import of crypto, os, perf_hooks or url is the module object
/// (bd-9vouw.540): it was refused unless every use was a call that lowering
/// recognizes. The second program has only such calls. The expected lines are
/// Node v26.15.1's.
#[test]
fn default_imports_work_as_objects_bd_9vouw_540() -> Result<(), String> {
    let objects = r#"import url, { pathToFileURL } from 'url';
import os from 'node:os';
import { default as crypto } from 'crypto';
import perf from 'perf_hooks';
const { fileURLToPath } = url;
function hash(module) { return module.createHash('sha256').update('a').digest('hex').slice(0, 8); }
function shadow(url) { return url.host; }
console.log(typeof url, fileURLToPath('file:///x/y'), new url.URL('http://a.b/c').host, pathToFileURL('/q').href);
console.log(typeof os.platform, os['EOL'] === os.EOL, hash(crypto), typeof perf.performance.now(), shadow({ host: 1 }));
"#;
    let calls = r#"import os from 'os';
import url from 'url';
function shadow(os) { return os; }
console.log(os.EOL === '\n', typeof os.platform(), url.fileURLToPath('file:///x'), shadow(4));
"#;
    for (source, expected) in [
        (
            objects,
            &[
                "object /x/y a.b file:///q",
                "function true ca978112 number 1",
            ][..],
        ),
        (calls, &["true string /x 4"][..]),
    ] {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            assert_eq!(standalone(source, lane)?, expected, "{lane:?}");
        }
        assert_output(&[("app.mjs", source)], expected);
    }
    assert_output(
        &[
            (
                "lib.mjs",
                r#"import url from 'url';
export { url };
export { default as os } from 'os';
"#,
            ),
            (
                "app.mjs",
                r#"import { url, os } from './lib.mjs';
console.log(new url.URL('http://a.b/c').host, os.EOL === '\n', typeof os.platform());
"#,
            ),
        ],
        &["a.b true string"],
    );
    Ok(())
}

/// A named import of crypto, os or url may be used as any other binding: as a
/// value, for an export whose call lowering does not know, or exported again.
/// Each program was refused with "access to 'require' requires effect
/// 'fs.read'". The last one has only calls that lowering recognizes. The
/// expected lines are Node v26.15.1's.
#[test]
fn named_imports_work_as_values_bd_9vouw_540() -> Result<(), String> {
    for (source, expected) in [
        (
            "import { createHash } from 'node:crypto'; console.log(typeof createHash, createHash('sha256').update('a').digest('hex').slice(0, 8));",
            "function ca978112",
        ),
        (
            "import { createHash as sha, timingSafeEqual } from 'crypto'; const f = (g) => g('sha256').update('a').digest(); console.log(timingSafeEqual(f(sha), f(sha)), [sha].length);",
            "true 1",
        ),
        (
            "import crypto, { createHash } from 'crypto'; const own = createHash; crypto.createHash = null; console.log(own === createHash, typeof createHash);",
            "true function",
        ),
        (
            "import { platform, constants, EOL } from 'os'; console.log([platform].map((f) => typeof f()).join(), constants.signals.SIGINT, EOL === '\\n');",
            "string 2 true",
        ),
        (
            "import { pathToFileURL, fileURLToPath } from 'url'; console.log(pathToFileURL('/a b').href, ['file:///a'].map((u) => fileURLToPath(u)).join());",
            "file:///a%20b /a",
        ),
        (
            "import { URL, parse, format } from 'node:url'; console.log(new URL('http://a/b').pathname, parse('http://a/b?c').query, format({ protocol: 'http', host: 'x' }));",
            "/b c http://x",
        ),
        (
            "import { createHash } from 'crypto'; const f = (createHash) => createHash + 1; console.log(f(1), createHash('sha256').update('a').digest('hex').slice(0, 8));",
            "2 ca978112",
        ),
    ] {
        for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
            assert_eq!(standalone(source, lane)?, [expected], "{lane:?}: {source}");
        }
        assert_output(&[("app.mjs", source)], &[expected]);
    }
    let exported = "import { createHash } from 'crypto'; export { createHash }; export { platform } from 'os'; console.log(createHash('sha256').update('a').digest('hex').length);";
    assert_eq!(standalone(exported, LaneChoice::QuickJs)?, ["64"]);
    Ok(())
}

/// The module object gives no authority: a random value still needs its grant.
#[test]
fn a_named_entropy_import_used_as_a_value_needs_its_grant_bd_9vouw_540() {
    for source in [
        "import { randomUUID } from 'crypto'; const f = randomUUID; f(); console.log('made');",
        "import { randomBytes } from 'crypto'; [randomBytes].forEach((make) => make(8)); console.log('made');",
    ] {
        let refused = standalone(source, LaneChoice::QuickJs).expect_err(source);
        assert!(refused.contains("random_read"), "{refused}");
        assert_eq!(
            standalone_with(source, LaneChoice::QuickJs, &["random_read"]),
            Ok(vec!["made".to_string()]),
            "{source}"
        );
    }
}

/// A side-effect-only import of a core module runs the program.
#[test]
fn side_effect_import_of_a_core_module() {
    assert_output(
        &[("app.mjs", "import 'node:path';\nconsole.log('ok');\n")],
        &["ok"],
    );
}

#[test]
fn filesystem_literal_dynamic_and_cross_file_requires_share_one_provider() {
    assert_output(
        &[
            (
                "app.cjs",
                r#"
const load = require;
const fs = load('fs');
const literal = require('node:fs');
const child = require('./child.cjs');
console.log(fs === literal, fs === child.fs,
    fs.promises === child.promises, load('node:fs/promises') === child.promises);
fs.marker = 31;
console.log(child.fs.marker, typeof child.promises.readFile);
fs.readFileSync = function() { return 'replacement'; };
console.log(literal.readFileSync('unread'), require('fs').readFileSync('unread'));
child.promises.readFile = function() { return Promise.resolve('promise replacement'); };
require('fs/promises').readFile('unread').then(value => console.log(value));
"#,
            ),
            (
                "child.cjs",
                "module.exports = {fs: require('fs'), promises: require('fs/promises')};",
            ),
        ],
        &[
            "true true true true",
            "31 function",
            "replacement replacement",
            "promise replacement",
        ],
    );
}

#[test]
fn ordinary_filesystem_promises_imports_share_the_commonjs_module() {
    assert_output(
        &[
            (
                "app.mjs",
                r#"
import promises, {readFile, open, constants} from 'node:fs/promises';
import * as namespace from 'fs/promises';
import child from './child.cjs';
console.log(promises === child, namespace.default === child,
    readFile === child.readFile, open === child.open, constants === child.constants);
import('fs/promises').then(function(again) { console.log(again === namespace); });
"#,
            ),
            ("child.cjs", "module.exports = require('fs').promises;"),
        ],
        &["true true true true true", "true"],
    );
}

#[test]
fn native_source_modules_share_identity_across_commonjs_load_forms() {
    for specifier in [
        "util",
        "util/types",
        "assert",
        "assert/strict",
        "events",
        "buffer",
        "string_decoder",
        "stream",
        "stream/promises",
        "timers",
        "timers/promises",
        "tty",
        "punycode",
        "sys",
    ] {
        let entry = format!(
            "const literal = require('{specifier}'); const load = require; \
             const child = require('./child.cjs'); \
             console.log(literal === load('node:{specifier}'), literal === child);"
        );
        let child = format!("module.exports = require('node:{specifier}');");
        assert_output(
            &[("app.cjs", &entry), ("child.cjs", &child)],
            &["true true"],
        );
    }
}

/// A local module that imports path: its results reach the importer's console.
#[test]
fn imported_module_uses_a_core_module() {
    assert_output(
        &[
            (
                "lib.mjs",
                "import path from 'node:path';\nexport function rel(file) { return path.join('src', file); }\n",
            ),
            (
                "app.mjs",
                "import { rel } from './lib.mjs';\nconsole.log(rel('main.js'));\n",
            ),
        ],
        &["src/main.js"],
    );
}

/// Named path imports (the path module object): Node's join, resolve and argument errors.
#[test]
fn path_named_imports() {
    assert_output(
        &[(
            "app.mjs",
            "import { join, dirname, basename, resolve, relative, sep, posix } from 'node:path';\nconsole.log(join('a', 'b', '../c'), dirname('/x/y/z.js'), basename('/x/y.js', '.js'), resolve('/a', 'b', '../c'), relative('/a/b', '/a/c/d'), sep, posix.join('p', 'q'));\ntry { join('a', 1); } catch (error) { console.log(error.code, error.message); }\ntry { resolve('a', 1, 'b'); } catch (error) { console.log(error.code, error.message); }\n",
        )],
        &[
            "a/c /x/y y /a/c ../c/d / p/q",
            "ERR_INVALID_ARG_TYPE The \"path\" argument must be of type string. Received type number (1)",
            "ERR_INVALID_ARG_TYPE The \"paths[1]\" argument must be of type string. Received type number (1)",
        ],
    );
}

/// CommonJS: a destructured require, a require inside a function and an inline read of a function get the path module object; the facade's alias still works.
#[test]
fn path_module_object_in_commonjs() {
    assert_output(
        &[(
            "app.cjs",
            "const { join, extname } = require('path');\nfunction nested() { const p = require('node:path'); return p.dirname('/q/r.txt'); }\nconst parse = require('path').parse;\nconst path = require('path');\nconsole.log(join('x', 'y'), extname('f.md'), nested(), parse('/home/u/f.txt').name, path.join('m', 'n'));\n",
        )],
        &["x/y .md /q f m/n"],
    );
}

/// Named exports that are realm globals (URL, Buffer, atob, performance, the timers) read the globals, aliased or not.
#[test]
fn named_imports_of_realm_globals() {
    assert_output(
        &[(
            "app.mjs",
            "import { URL, fileURLToPath } from 'node:url';\nimport { Buffer as B, atob } from 'node:buffer';\nimport { performance } from 'node:perf_hooks';\nimport { setTimeout as later } from 'node:timers';\nconsole.log(new URL('https://a.b/c?d=1').searchParams.get('d'), fileURLToPath('file:///x'), B.from('hi').toString('hex'), atob('aGk='), typeof performance.now());\nlater(() => console.log('later'), 1);\n",
        )],
        &["1 /x 6869 hi number", "later"],
    );
}

/// Named imports from modules whose facade lowers member calls on an alias (crypto, os, querystring, timers/promises, zlib); a local of the same name shadows the import.
#[test]
fn named_imports_of_member_modules() {
    assert_output(
        &[(
            "app.mjs",
            "import { createHash } from 'node:crypto';\nimport { EOL, platform } from 'node:os';\nimport { stringify } from 'node:querystring';\nimport { setTimeout as sleep } from 'node:timers/promises';\nimport { gzipSync, gunzipSync } from 'node:zlib';\nconsole.log(createHash('sha256').update('a').digest('hex').slice(0, 8), EOL === '\\n', typeof platform(), stringify({ a: 1 }), gunzipSync(gzipSync('z')).toString());\nfunction inner() { const createHash = () => 'shadowed'; return createHash(); }\nfor (const stringify of ['loop']) console.log(stringify);\nconsole.log(inner());\nawait sleep(1);\nconsole.log('slept');\n",
        )],
        &["ca978112 true string a=1 z", "loop", "shadowed", "slept"],
    );
}

/// A local require disables the legacy facade rewrite. The real static
/// import still loads the native provider without calling that guest binding.
#[test]
fn a_program_with_its_own_require_uses_the_native_import_provider() {
    assert_output(
        &[(
            "app.mjs",
            "import path from 'node:path';\nfunction require(specifier) { return specifier; }\nconsole.log(path.join('a', 'b'), require('local'));\n",
        )],
        &["a/b local"],
    );
}

/// An imported path alias passed as a value (the path module object since
/// the gate19 follow-up; before, a known gap refused as the ambient-authority
/// refusal of the rewritten require). Node prints a/b.
#[test]
fn an_imported_path_alias_passed_as_a_value_works() {
    assert_output(
        &[(
            "app.mjs",
            "import path from 'node:path';\nconst use = (p) => p.join('a', 'b');\nconsole.log(use(path));\n",
        )],
        &["a/b"],
    );
}

/// bd-9vouw.221: `export { ... } from` and `export * as ns from` a core
/// module the rewrite handles lower like the import of each name and a local
/// export, so an importer of the re-exporting module runs (vfile's
/// `lib/minpath.js` is the first file). Before, the re-export loaded the
/// module at run time and made the re-exporting module TopSecret, refused at
/// the importer's bounded-import contract. Node prints these two lines.
#[test]
fn reexports_of_core_modules_bd_9vouw_221() {
    assert_output(
        &[
            (
                "minpath.mjs",
                "export {default as minpath} from 'node:path'\n",
            ),
            (
                "re.mjs",
                "export { join, sep as separator, default } from 'node:path';\nexport * as posix from 'path';\nexport { format } from 'node:util';\nexport { URL as Url } from 'node:url';\n",
            ),
            (
                "app.mjs",
                "import { minpath } from './minpath.mjs';\nimport p, { join, separator, posix, format, Url } from './re.mjs';\nconsole.log(minpath.join('x', 'y'), join('a', 'b'), separator, p.basename('/q/r.txt'), posix.extname('s.md'));\nconsole.log(format('%s-%d', 'n', 4), new Url('https://e.org/p?q=1').pathname, Url === URL);\n",
            ),
        ],
        &["x/y a/b / r.txt .md", "n-4 /p true"],
    );
}

/// Planted negative for bd-9vouw.221: a re-export of a core module no facade
/// serves stays opaque, so the importer that prints a result of the
/// re-exporting module is still refused at its bounded-import contract
/// (Node prints 1).
#[test]
fn a_reexport_of_an_unmodeled_core_module_stays_refused_bd_9vouw_221() {
    assert_refused(
        &[
            (
                "lib.mjs",
                "export { Worker } from 'node:worker_threads';\nexport function f() { return 1; }\n",
            ),
            (
                "app.mjs",
                "import { f } from './lib.mjs';\nconsole.log(f());\n",
            ),
        ],
        "bounded-import contract",
    );
}

/// Exercise runtime module loading, deliberately avoiding the legacy literal
/// require rewrites. The same provider must serve both spellings and both
/// import forms, including source-backed factories and callable CJS exports.
#[test]
fn ordinary_native_imports_share_runtime_require_identity() {
    for (alias, key) in [
        ("buffer", "Buffer"),
        ("crypto", "createHash"),
        ("zlib", "gzipSync"),
        ("module", "createRequire"),
        ("events", "EventEmitter"),
        ("os", "platform"),
        ("querystring", "stringify"),
        ("url", "URL"),
        ("timers", "setTimeout"),
        ("perf_hooks", "performance"),
        ("path", "join"),
        ("path/posix", "join"),
        ("path/win32", "join"),
        ("util", "format"),
        ("util/types", "isDate"),
        ("assert", "ok"),
        ("assert/strict", "ok"),
        ("string_decoder", "StringDecoder"),
        ("timers/promises", "setTimeout"),
        ("stream", "Readable"),
        ("stream/promises", "pipeline"),
        ("tty", "isatty"),
        ("punycode", "toASCII"),
        ("sys", "format"),
    ] {
        let commonjs = format!(
            r#"
const load = require;
const commonjs = load('{alias}');
import('node:{alias}').then(async function(namespace) {{
    const again = await import('{alias}');
    console.log(namespace === again, namespace.default === commonjs,
        commonjs === load('node:{alias}'),
        namespace['{key}'] === commonjs['{key}'],
        typeof namespace['{key}'] !== 'undefined');
}});
"#
        );
        assert_output(&[("app.cjs", &commonjs)], &["true true true true true"]);

        let esm = format!(
            r#"
import load from './load.cjs';
import * as namespace from '{alias}';
import * as prefixed from 'node:{alias}';
function require(specifier) {{ return 'local:' + specifier; }}
const commonjs = load('node:{alias}');
import('{alias}').then(function(again) {{
    console.log(namespace === prefixed, namespace === again,
        namespace.default === commonjs,
        namespace['{key}'] === commonjs['{key}'],
        typeof namespace['{key}'] !== 'undefined', require('sentinel'));
}});
"#
        );
        assert_output(
            &[
                ("app.mjs", &esm),
                (
                    "load.cjs",
                    "module.exports = function(name) { return require(name); };",
                ),
            ],
            &["true true true true true local:sentinel"],
        );
    }
}

/// These operations cross module boundaries; checking only import success or
/// typeof would miss unusable function values and mismatched Buffer storage.
#[test]
fn ordinary_dynamic_imports_execute_crypto_compression_and_path_operations() {
    assert_output(
        &[(
            "app.cjs",
            r#"
async function main() {
    const buffer = await import('node:buffer');
    const crypto = await import('crypto');
    const zlib = await import('node:zlib');
    const path = await import('path');
    const bytes = buffer.Buffer.from('native');
    console.log(bytes.toString('hex'));
    console.log(crypto.createHash('sha256').update('abc').digest('hex'));
    console.log(zlib.gunzipSync(zlib.gzipSync(bytes)).toString());
    console.log(path.join('a', 'b', '..', 'c'));
}
main();
"#,
        )],
        &[
            "6e6174697665",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            "native",
            "a/c",
        ],
    );
}

/// Namespace exports snapshot the first load; the default export remains the
/// mutable runtime CJS object. Neither assignment nor reflection can replace a
/// namespace export, and a guest's @@toStringTag does not grant exotic behavior.
#[test]
fn ordinary_native_namespaces_keep_snapshots_and_reject_export_mutation() {
    for (alias, key) in [
        ("buffer", "Buffer"),
        ("crypto", "createHash"),
        ("zlib", "gzipSync"),
        ("path", "join"),
    ] {
        let source = format!(
            r#"
const load = require;
const commonjs = load('{alias}');
import('node:{alias}').then(async function(namespace) {{
    const original = namespace['{key}'];
    const replacement = function() {{ return 'changed'; }};
    commonjs['{key}'] = replacement;
    commonjs.guestAdded = true;
    const again = await import('{alias}');
    console.log(again === namespace, again.default === commonjs,
        again['{key}'] === original, again.default['{key}'](),
        'guestAdded' in again);
    console.log(Reflect.set(namespace, '{key}', replacement),
        Reflect.defineProperty(namespace, '{key}', {{value: replacement}}),
        Reflect.deleteProperty(namespace, '{key}'),
        namespace['{key}'] === original,
        Object.getPrototypeOf(namespace) === null, Object.isExtensible(namespace),
        Object.getOwnPropertyDescriptor(namespace, '{key}').writable);
    const fake = {{value: original}};
    fake[Symbol.toStringTag] = 'Module';
    console.log(Reflect.set(fake, 'value', replacement),
        Reflect.defineProperty(fake, 'value', {{value: original}}),
        Reflect.deleteProperty(fake, 'value'));
}});
"#
        );
        assert_output(
            &[("app.cjs", &source)],
            &[
                "true true true changed false",
                "false false false true true false true",
                "true true true",
            ],
        );
    }
}

/// Ordinary dynamic imports cannot acquire scheduling authority merely by
/// reaching a native factory. The same contract is enforced for static imports.
#[test]
fn ordinary_native_imports_require_the_provider_capabilities() {
    for alias in ["timers", "timers/promises", "stream", "stream/promises"] {
        for (name, source) in [
            ("app.cjs", format!("import('node:{alias}');")),
            (
                "app.mjs",
                format!(
                    "import * as namespace from 'node:{alias}';\nfunction require(name) {{ return name; }}\n"
                ),
            ),
        ] {
            with_tree(&[(name, &source)], |root| {
                for lane in [LaneChoice::QuickJs, LaneChoice::V8] {
                    let error = run_with_capabilities(root, lane, &["module_load", "builtin"])
                        .expect_err("native import must not confer Timer authority");
                    assert!(
                        error.to_ascii_lowercase().contains("timer"),
                        "{lane:?} {alias} {name}: {error}"
                    );
                }
            });
        }
    }
}
