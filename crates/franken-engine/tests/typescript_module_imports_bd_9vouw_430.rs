//! bd-9vouw.430: a TypeScript file a module imports is normalized as the
//! entry file is. The module loader parsed an imported `.ts` / `.mts` file
//! as JavaScript, so its first type annotation (`a: number`) or
//! `export interface` failed the import as unsupported syntax, and no
//! multi-file TypeScript program ran. A file of declarations only, an empty
//! file and one holding only comments are modules with no code and no
//! exports. They failed as empty sources. Expected output is Bun 1.4.2's
//! (Node v22.2.0 does not run TypeScript).
//!
//! Typed hostcall annotations use the same preparation boundary for imported
//! JavaScript and TypeScript. Their authority belongs to the exact free call,
//! while local calls, member calls and literal text retain ordinary semantics.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn invoke_module(root: &Path, entry: &str) -> (Output, serde_json::Value) {
    let report = root.join(format!("{entry}.report.json"));
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args([
            "run",
            "--input",
            root.join(entry).to_str().expect("utf8 path"),
            "--goal",
            "module",
            "--extension-id",
            "typescript-module-imports",
            "--out",
            report.to_str().expect("utf8 path"),
        ])
        .output()
        .expect("frankenctl should execute");
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap_or_else(|error| {
            panic!(
                "read report: {error}; frankenctl stderr: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        }))
        .expect("report json");
    (output, report)
}

fn run_module(root: &Path, entry: &str) -> Vec<String> {
    let (output, report) = invoke_module(root, entry);
    assert!(
        output.status.success(),
        "frankenctl failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    report["console_output"]
        .as_array()
        .expect("console_output")
        .iter()
        .filter_map(|entry| entry["message"].as_str().map(str::to_string))
        .collect()
}

fn module_root(label: &str) -> PathBuf {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time after unix epoch")
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "bd_9vouw_430_{label}_{}_{nonce}",
        std::process::id()
    ));
    std::fs::create_dir_all(&root).expect("persistent temp dir");
    root
}

fn write_imported_module(root: &Path, extension: &str, source: &str) {
    std::fs::write(root.join("package.json"), "{\"type\":\"module\"}\n")
        .expect("ES module package");
    std::fs::write(root.join(format!("lib.{extension}")), source).expect("imported module");
    std::fs::write(
        root.join("main.mjs"),
        format!("import './lib.{extension}';\nconsole.log('entry');\n"),
    )
    .expect("entry module");
}

#[test]
fn imported_typescript_and_empty_modules_load() {
    let root = module_root("ts_mod");
    for (name, source) in [
        (
            "lib.ts",
            "export function add(a: number, b: number): number { return a + b; }\nexport const label: string = 'sum';\nexport class Box<T> { constructor(public value: T) {} }\n",
        ),
        (
            "types.ts",
            "export interface User { id: number; name: string }\nexport type Id = number;\n",
        ),
        ("helper.mts", "export const n: number = 2;\n"),
        ("empty.mjs", ""),
        (
            "comments.mjs",
            "// nothing but a comment\n/* and another */\n",
        ),
        (
            "main.ts",
            "import { add, label, Box } from './lib.ts';\nimport { User } from './types.ts';\nimport type { Id } from './types.ts';\nimport { n } from './helper.mts';\nimport './empty.mjs';\nimport './comments.mjs';\nconst u: User = { id: 1 as Id, name: 'a' };\nconsole.log(label, add(1, n), u.name, u.id, new Box<string>('b').value);\n",
        ),
    ] {
        std::fs::write(root.join(name), source).expect("write module");
    }
    assert_eq!(run_module(&root, "main.ts"), ["sum 3 a 1 b"]);
}

#[test]
fn imported_typed_hostcalls_keep_exact_dispatch_through_nested_calls_hoisting_and_spread() {
    for extension in ["js", "mjs", "ts"] {
        let root = module_root(&format!("typed_dispatch_{extension}"));
        write_imported_module(
            &root,
            extension,
            r#"
export function nested() {
    hostcall<"console:log">(
        "nested", hostcall<"builtin:JsonParse">('{"value":41}').value + 1
    );
}
for (let index = 0; index < 1; hostcall<"console:log">("update"), index++) {
    hostcall<"console:log">("body");
}
nested();
hostcall<"console:log">(...["spread", hostcall<"builtin:JsonParse">("43")]);
"#,
        );
        assert_eq!(
            run_module(&root, "main.mjs"),
            ["body", "update", "nested 42", "spread 43", "entry"],
            "imported .{extension} calls must retain their own dispatch tags"
        );
    }
}

#[test]
fn imported_typed_hostcalls_preserve_local_calls_member_calls_and_literal_text() {
    for extension in ["js", "mjs", "ts"] {
        let root = module_root(&format!("typed_scope_{extension}"));
        write_imported_module(
            &root,
            extension,
            r#"
export function invokeLocal(hostcall) {
    return hostcall<"fs:write">("parameter");
}
const object = { hostcall(value) { return value + "-method"; } };
const local = invokeLocal(value => value + "-local");
const member = object.hostcall<"net:request">("member");
hostcall<"console:log">(local, member);
{
    const hostcall = value => value + "-block";
    console.log(hostcall<"fs:read">(...["block"]));
}
const quoted = 'hostcall<"fs:write">("sentinel", "altered")';
const template = `hostcall<"console:log">("literal")`;
const pattern = /hostcall<"fs:write">/;
hostcall<"console:log">(quoted);
hostcall<"console:log">(template);
hostcall<"console:log">(pattern.source);
"#,
        );
        assert_eq!(
            run_module(&root, "main.mjs"),
            [
                "parameter-local member-method",
                "block-block",
                "hostcall<\"fs:write\">(\"sentinel\", \"altered\")",
                "hostcall<\"console:log\">(\"literal\")",
                "hostcall<\"fs:write\">",
                "entry",
            ],
            "imported .{extension} local and member calls must not donate authority"
        );
    }
}

#[test]
fn imported_mixed_hostcalls_reject_missing_annotations_before_module_effects() {
    for extension in ["js", "mjs", "ts"] {
        for (label, calls) in [
            (
                "plain_first",
                "hostcall('plain'); hostcall<\"console:log\">('typed');",
            ),
            (
                "plain_last",
                "hostcall<\"console:log\">('typed'); hostcall('plain');",
            ),
            (
                "plain_spread",
                "hostcall<\"console:log\">('typed'); hostcall(...['plain']);",
            ),
        ] {
            let root = module_root(&format!("typed_missing_{extension}_{label}"));
            write_imported_module(
                &root,
                extension,
                &format!("export const loaded = true; console.log('before'); {calls}\n"),
            );
            let (output, report) = invoke_module(&root, "main.mjs");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.code(), Some(2), "{stderr}");
            assert!(
                stderr.contains("hostcall invocation missing capability annotation"),
                "imported .{extension} {label} must fail the capability contract: {stderr}"
            );
            assert_eq!(
                report["replay_input"]["execution"]["console_output"],
                serde_json::json!([]),
                "a rejected imported module must have no guest effects"
            );
        }
    }
}

#[test]
fn imported_typed_hostcalls_reach_the_exact_runtime_capability_gate() {
    for extension in ["js", "mjs", "ts"] {
        let root = module_root(&format!("typed_denial_{extension}"));
        let target = root.join("blocked.txt");
        std::fs::write(&target, "unchanged").expect("sentinel file");
        let target_literal = serde_json::to_string(target.to_str().expect("utf8 target path"))
            .expect("path literal");
        write_imported_module(
            &root,
            extension,
            &format!(
                r#"
export const loaded = true;
console.log("before");
try {{
    hostcall<"fs:write">(...[{target_literal}, "changed"]);
}} catch (error) {{
    console.log("caught");
}}
console.log("after");
"#
            ),
        );
        let (output, report) = invoke_module(&root, "main.mjs");
        assert_eq!(
            output.status.code(),
            Some(2),
            "imported .{extension} must enforce the missing filesystem grant: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(report["classification"], "capability_denied");
        assert_eq!(report["replay_input"]["denied_capability"], "fs:write");
        let execution = &report["replay_input"]["execution"];
        assert_eq!(
            execution["error"]["CapabilityDenied"]["capability"],
            "fs:write"
        );
        let console = execution["console_output"]
            .as_array()
            .expect("failed execution console prefix");
        assert_eq!(console.len(), 1, "a denial must stop module evaluation");
        assert_eq!(console[0]["message"], "before");
        assert_eq!(
            std::fs::read_to_string(&target).expect("read sentinel file"),
            "unchanged"
        );
        let denial = report["committed_evidence_chain"]["entries"]
            .as_array()
            .expect("committed evidence entries")
            .iter()
            .find(|entry| entry["metadata"]["outcome"] == "capability_denied")
            .expect("capability denial evidence");
        assert_eq!(denial["metadata"]["denied_capability"], "fs:write");
        assert_eq!(denial["chosen_action"]["action_name"], "terminate");
        assert!(denial["signed_envelope"]["signature"].is_object());
    }
}
