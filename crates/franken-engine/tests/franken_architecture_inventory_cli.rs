#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("franken-engine sits two levels under workspace root")
        .to_path_buf()
}

fn inventory_command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_franken-architecture-inventory"))
}

fn synthetic_repo_fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let src = root.join("crates/franken-engine/src");
    let bin = src.join("bin");
    fs::create_dir_all(&bin).expect("mkdir src/bin");
    fs::create_dir_all(root.join("docs")).expect("mkdir docs");
    fs::write(
        root.join("crates/franken-engine/Cargo.toml"),
        "[package]\nname = \"frankenengine-engine\"\nversion = \"0.3.0\"\n\n[[bin]]\nname = \"demo-bin\"\npath = \"src/bin/demo_bin.rs\"\n",
    )
    .expect("write Cargo.toml");
    fs::write(src.join("lib.rs"), "pub mod alpha;\npub mod beta_gate;\n").expect("write lib.rs");
    fs::write(src.join("alpha.rs"), "pub fn alpha() {}\n").expect("write alpha.rs");
    fs::write(src.join("beta_gate.rs"), "pub fn gate() {}\n").expect("write beta_gate.rs");
    fs::write(bin.join("demo_bin.rs"), "fn main() {}\n").expect("write demo_bin.rs");
    dir
}

#[test]
fn architecture_inventory_stdout_mode_produces_expected_markdown() {
    let output = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--stdout")
        .output()
        .expect("run architecture inventory with --stdout");

    assert!(
        output.status.success(),
        "stdout mode should succeed:\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    assert!(
        stdout.contains("# FrankenEngine Architecture Inventory"),
        "should contain main header"
    );
    assert!(stdout.contains("## Summary"), "should contain Summary");
    assert!(
        stdout.contains("## Source Module Files"),
        "should contain Source Module Files section"
    );
    assert!(
        stdout.contains("## Release Binary Targets"),
        "should contain Release Binary Targets section"
    );
    assert!(
        stdout.contains("| "),
        "should contain markdown table formatting"
    );
}

#[test]
fn architecture_inventory_check_mode_succeeds_when_file_current() {
    let check_output = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--check")
        .output()
        .expect("run architecture inventory with --check");

    assert!(
        check_output.status.success(),
        "check mode should succeed when docs/ARCHITECTURE_INVENTORY.md is current:\nstderr:\n{}",
        String::from_utf8_lossy(&check_output.stderr)
    );

    let stdout = String::from_utf8(check_output.stdout).expect("stdout utf8");
    assert!(
        stdout.contains("is up to date"),
        "check mode should indicate file is current: {stdout}"
    );
}

#[test]
fn architecture_inventory_write_mode_creates_file() {
    let fixture = synthetic_repo_fixture();
    let output = inventory_command()
        .arg("--repo-root")
        .arg(fixture.path())
        .output()
        .expect("run architecture inventory in write mode");

    assert!(
        output.status.success(),
        "write mode should succeed on isolated repo fixture:\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    assert!(
        stdout.contains("wrote"),
        "write mode should indicate file was written: {stdout}"
    );
    assert!(
        stdout.contains("ARCHITECTURE_INVENTORY.md"),
        "should reference the output file: {stdout}"
    );

    let expected_path = fixture.path().join("docs/ARCHITECTURE_INVENTORY.md");
    assert!(
        expected_path.exists(),
        "output file should exist at {}",
        expected_path.display()
    );

    let check = inventory_command()
        .arg("--repo-root")
        .arg(fixture.path())
        .arg("--check")
        .output()
        .expect("check written fixture");
    assert!(
        check.status.success(),
        "check mode must pass immediately after write mode: stderr={}",
        String::from_utf8_lossy(&check.stderr)
    );
}

#[test]
fn architecture_inventory_unknown_argument_produces_error() {
    let output = inventory_command()
        .arg("--unknown-flag")
        .output()
        .expect("run architecture inventory with unknown flag");

    assert!(
        !output.status.success(),
        "unknown flags must fail closed:\nstdout:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr utf8");
    assert!(
        stderr.contains("unrecognized argument: --unknown-flag"),
        "expected unrecognized argument diagnostic on stderr: {stderr}"
    );
}

#[test]
fn architecture_inventory_help_functionality() {
    for help_arg in ["--help", "-h"] {
        let output = inventory_command()
            .arg(help_arg)
            .output()
            .unwrap_or_else(|_| panic!("run architecture inventory with {help_arg}"));

        assert!(
            output.status.success(),
            "{help_arg} should exit 0: stderr={}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
        assert!(
            stdout.contains("franken-architecture-inventory usage:"),
            "{help_arg} should print usage text: {stdout}"
        );
    }
}

#[test]
fn architecture_inventory_multiple_modes_last_wins() {
    let output = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--check")
        .arg("--stdout")
        .output()
        .expect("run architecture inventory with multiple flags");

    assert!(
        output.status.success(),
        "multiple flags should succeed with last mode winning:\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    assert!(
        stdout.contains("# FrankenEngine Architecture Inventory"),
        "stdout flag should override check flag"
    );
    assert!(
        !stdout.contains("is up to date"),
        "should not see check mode message when stdout mode is active"
    );
}

#[test]
fn architecture_inventory_stdout_output_deterministic() {
    let output1 = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--stdout")
        .output()
        .expect("run architecture inventory first time");

    let output2 = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--stdout")
        .output()
        .expect("run architecture inventory second time");

    assert!(output1.status.success() && output2.status.success());

    let stdout1 = String::from_utf8(output1.stdout).expect("stdout1 utf8");
    let stdout2 = String::from_utf8(output2.stdout).expect("stdout2 utf8");

    assert_eq!(
        stdout1, stdout2,
        "consecutive runs should produce identical output"
    );
}

#[test]
fn architecture_inventory_output_contains_expected_crate_structure() {
    let output = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--stdout")
        .output()
        .expect("run architecture inventory");
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    assert!(
        stdout.contains("crates/franken-engine/src/baseline_interpreter.rs"),
        "should document baseline_interpreter source module"
    );
    assert!(
        stdout.contains("crates/franken-engine/src/bin/frankenctl.rs"),
        "should document frankenctl release binary target"
    );
}

#[test]
fn architecture_inventory_markdown_format_validation() {
    let output = inventory_command()
        .arg("--repo-root")
        .arg(repo_root())
        .arg("--stdout")
        .output()
        .expect("run architecture inventory");
    assert!(output.status.success());

    let stdout = String::from_utf8(output.stdout).expect("stdout utf8");
    assert!(
        stdout.starts_with("# "),
        "should start with top-level header"
    );

    let has_level2_header = stdout.lines().any(|line| line.starts_with("## "));
    assert!(has_level2_header, "should have level 2 headers");
    assert!(
        !stdout.contains("######## "),
        "should not have excessive header levels"
    );
}

#[test]
fn architecture_inventory_error_handling_invalid_repo_state() {
    let empty_dir = tempfile::tempdir().expect("tempdir");
    let output = inventory_command()
        .arg("--repo-root")
        .arg(empty_dir.path())
        .arg("--check")
        .output()
        .expect("run architecture inventory on empty dir");

    assert!(
        !output.status.success(),
        "invalid repo root must fail closed"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr utf8");
    assert!(
        stderr.contains("architecture inventory failed:"),
        "errors should have meaningful prefix: {stderr}"
    );
}
