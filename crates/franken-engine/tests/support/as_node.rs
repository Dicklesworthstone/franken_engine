//! Compares what `frankenctl run` prints for a program with what Node prints.
//!
//! `fixtures/<folder>/<program>.cjs` prints one row a line. Next to it,
//! `<program>.node26.txt` is the output of Node v26.15.1, and
//! `<program>.node24.txt` and `<program>.node22.txt` have the lines that Node
//! v24.24.0 and v22.24.0 print otherwise, as `<line number><tab><line>`. All
//! three were run live, with `TZ=UTC`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Rows of a program where the engine is known to differ. They must differ:
/// a row that has become right has to leave the list.
pub struct Different {
    pub program: &'static str,
    /// The releases, such as `node22`; none stands for all three.
    pub releases: &'static [&'static str],
    /// How Node's lines start.
    pub rows: &'static [&'static str],
    pub why: &'static str,
}

fn text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// What Node prints for the release, one line a row.
fn expected(program: &Path, release: &str) -> Vec<String> {
    let mut lines: Vec<String> = text(&program.with_extension("node26.txt"))
        .lines()
        .map(str::to_string)
        .collect();
    if release != "node26" {
        for line in text(&program.with_extension(format!("{release}.txt"))).lines() {
            let (number, older) = line.split_once('\t').expect("a number and a line");
            lines[number.parse::<usize>().expect("a line number") - 1] = older.to_string();
        }
    }
    lines
}

fn printed(program: &Path, release: &str, flags: &[&str]) -> Vec<String> {
    let output = Command::new(env!("CARGO_BIN_EXE_frankenctl"))
        .args(["run", "--extension-id", "as-node", "--input"])
        .arg(program.with_extension("cjs"))
        .args(["--node-builtins", release])
        .args(["--instruction-budget", "500000000", "--allow-random"])
        .args(flags)
        .output()
        .expect("frankenctl starts");
    assert!(
        output.status.success(),
        "{} for {release} {flags:?}: {}",
        program.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("the report is JSON");
    report["console_output"]
        .as_array()
        .expect("console output")
        .iter()
        .flat_map(|entry| entry["message"].as_str().expect("a message").lines())
        .map(str::to_string)
        .collect()
}

/// All rows of a program, for three releases and in both execution modes.
pub fn matches_node(folder: &str, program: &str, different: &[Different]) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(folder)
        .join(program);
    let mut wrong: BTreeMap<String, Vec<String>> = BTreeMap::new();
    std::thread::scope(|scope| {
        let runs: Vec<_> = [
            ("node22", &[][..]),
            ("node24", &[][..]),
            ("node26", &[][..]),
            ("node26", &["--safe-mode"][..]),
        ]
        .into_iter()
        .map(|(release, flags)| {
            let path = &path;
            let run = scope.spawn(move || (expected(path, release), printed(path, release, flags)));
            (release, flags, run)
        })
        .collect();
        for (release, flags, run) in runs {
            let (node, engine) = run.join().expect("a finished comparison");
            assert!(!node.is_empty(), "{program}");
            let known: Vec<&str> = different
                .iter()
                .filter(|known| {
                    known.program == program
                        && !known.why.is_empty()
                        && (known.releases.is_empty() || known.releases.contains(&release))
                })
                .flat_map(|known| known.rows.iter().copied())
                .collect();
            let rows: Vec<String> = (0..node.len().max(engine.len()))
                .filter(|&line| {
                    let (node, engine) = (node.get(line), engine.get(line));
                    let is_known =
                        node.is_some_and(|text| known.iter().any(|row| text.starts_with(row)));
                    (node == engine) == is_known
                })
                .map(|line| {
                    format!(
                        "{}: Node {:?}, engine {:?}",
                        line + 1,
                        node.get(line),
                        engine.get(line)
                    )
                })
                .collect();
            if !rows.is_empty() {
                wrong.insert(format!("{release} {flags:?}, {} lines", node.len()), rows);
            }
        }
    });
    let report: Vec<String> = wrong
        .iter()
        .map(|(run, rows)| {
            format!(
                "{run}: {} wrong\n{}",
                rows.len(),
                rows[..rows.len().min(20)].join("\n")
            )
        })
        .collect();
    assert!(report.is_empty(), "{program}: {}", report.join("\n"));
}
