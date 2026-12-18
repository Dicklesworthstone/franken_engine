#![forbid(unsafe_code)]

use std::error::Error;
use std::fs;
use std::path::PathBuf;

use frankenengine_engine::conformance_harness::{
    ConformanceEvidenceCollector, ConformanceRunResult, ConformanceRunner, ConformanceWaiverSet,
};
use frankenengine_engine::workspace_locator::{
    maybe_handle_build_fingerprint_flag, resolve_engine_asset,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
struct CliArgs {
    manifest_path: PathBuf,
    output_root: PathBuf,
    waiver_path: Option<PathBuf>,
    attempt_id: Option<String>,
}

fn default_manifest_path(workspace_root: Option<&std::path::Path>) -> Result<PathBuf, String> {
    resolve_engine_asset(
        workspace_root,
        "tests/conformance/ifc_corpus/ifc_conformance_assets.json",
    )
    .map_err(|err| err.to_string())
}

fn default_output_root() -> PathBuf {
    PathBuf::from("artifacts/ifc_conformance")
}

fn parse_args() -> Result<CliArgs, String> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut workspace_root: Option<PathBuf> = None;
    let mut output_root = default_output_root();
    let mut waiver_path = None;
    let mut attempt_id = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--attempt-id" => {
                let id = args.next().ok_or("--attempt-id requires a value")?;
                if attempt_id.is_some()
                    || id.len() != 32
                    || !id.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return Err("expected a single 32-hex --attempt-id".to_string());
                }
                attempt_id = Some(id);
            }
            "--manifest" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--manifest requires a value".to_string())?;
                manifest_path = Some(PathBuf::from(value));
            }
            "--workspace-root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--workspace-root requires a value".to_string())?;
                workspace_root = Some(PathBuf::from(value));
            }
            "--output-root" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--output-root requires a value".to_string())?;
                output_root = PathBuf::from(value);
            }
            "--waivers" => {
                let value = args
                    .next()
                    .ok_or_else(|| "--waivers requires a value".to_string())?;
                waiver_path = Some(PathBuf::from(value));
            }
            "--help" | "-h" => {
                return Err(
                    "usage: franken_ifc_conformance_runner [--manifest <path>] [--workspace-root <path>] [--output-root <path>] [--waivers <path>] [--attempt-id <32-hex>]".to_string(),
                );
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    let manifest_path = match manifest_path {
        Some(path) => path,
        None => default_manifest_path(workspace_root.as_deref())?,
    };

    Ok(CliArgs {
        manifest_path,
        output_root,
        waiver_path,
        attempt_id,
    })
}

fn load_waivers(path: Option<&PathBuf>) -> Result<ConformanceWaiverSet, Box<dyn Error>> {
    match path {
        Some(path) => Ok(ConformanceWaiverSet::load_toml(path)?),
        None => Ok(ConformanceWaiverSet::default()),
    }
}

#[derive(Debug, Clone)]
struct IfcSummaryMetrics {
    ci_blocking_failures: u64,
    false_positive_count: u64,
    false_negative_count: u64,
    false_negative_direct_indirect_count: u64,
    benign_total: u64,
    exfil_total: u64,
    declassify_total: u64,
    stream_sha256: String,
}

fn read_ifc_summary_metrics(
    ifc_evidence_path: &std::path::Path,
    run: &ConformanceRunResult,
) -> Result<IfcSummaryMetrics, Box<dyn Error>> {
    let bytes = fs::read_to_string(ifc_evidence_path)?;
    // Check the entire canonical stream before parsing any numbers. This
    // also rejects duplicate JSON members, truncated tails and stale rows.
    let expected = run
        .ifc_fixture_evidence()?
        .ok_or("no IFC assets in the current run")?;
    if bytes.as_bytes() != expected.as_slice() {
        return Err("delivered IFC evidence differs from the current fixture run".into());
    }
    let first_line = bytes
        .lines()
        .next()
        .ok_or_else(|| "ifc evidence file is empty".to_string())?;
    let summary: Value = serde_json::from_str(first_line)?;
    let counter = |path: &str| {
        summary
            .pointer(path)
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("missing or invalid IFC counter {path}"))
    };

    Ok(IfcSummaryMetrics {
        ci_blocking_failures: counter("/ci_blocking_failures")?,
        false_positive_count: counter("/false_positive_count")?,
        false_negative_count: counter("/false_negative_count")?,
        false_negative_direct_indirect_count: counter("/false_negative_direct_indirect_count")?,
        benign_total: counter("/category_counts/benign/total")?,
        exfil_total: counter("/category_counts/exfil/total")?,
        declassify_total: counter("/category_counts/declassify/total")?,
        stream_sha256: format!("{:x}", Sha256::digest(&expected)),
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(payload) =
        maybe_handle_build_fingerprint_flag("franken_ifc_conformance_runner", &raw_args)
    {
        println!("{payload}");
        return Ok(());
    }
    let args =
        parse_args().map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidInput, err))?;

    let waivers = load_waivers(args.waiver_path.as_ref())?;
    let mut runner = ConformanceRunner::default();
    if let Some(attempt) = &args.attempt_id {
        runner.config.trace_prefix = format!("trace-conformance-{attempt}");
        // Release collection must never reuse another invocation's files.
        if let Some(parent) = args.output_root.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::create_dir(&args.output_root)?;
    }
    let run = runner.run(&args.manifest_path, &waivers)?;
    run.enforce_ci_gate()?;

    let collector = ConformanceEvidenceCollector::new(&args.output_root)?;
    let artifacts = collector.collect(&run)?;

    if let Some(ifc_path) = artifacts.ifc_conformance_evidence_path.as_ref() {
        let metrics = read_ifc_summary_metrics(ifc_path, &run)?;
        run.enforce_ci_gate()?;
        if metrics.ci_blocking_failures > 0 {
            return Err(format!(
                "IFC CI gate blocked: ci_blocking_failures={} (see {})",
                metrics.ci_blocking_failures,
                ifc_path.display()
            )
            .into());
        }

        println!("ifc stage=fixture");
        if let Some(attempt) = &args.attempt_id {
            println!("ifc attempt_id={attempt}");
            println!("ifc stream_sha256={}", metrics.stream_sha256);
        }
        println!(
            "ifc metric.ci_blocking_failures={}",
            metrics.ci_blocking_failures
        );
        println!(
            "ifc metric.false_positive_count={}",
            metrics.false_positive_count
        );
        println!(
            "ifc metric.false_negative_count={}",
            metrics.false_negative_count
        );
        println!(
            "ifc metric.false_negative_direct_indirect_count={}",
            metrics.false_negative_direct_indirect_count
        );
        println!("ifc metric.benign_total={}", metrics.benign_total);
        println!("ifc metric.exfil_total={}", metrics.exfil_total);
        println!("ifc metric.declassify_total={}", metrics.declassify_total);
    } else {
        return Err("collector did not emit ifc_conformance_evidence.jsonl".into());
    }

    println!("ifc run_id={}", run.run_id);
    println!("ifc assets={}", run.summary.total_assets);
    println!("ifc run_manifest={}", artifacts.run_manifest_path.display());
    println!(
        "ifc conformance_evidence={}",
        artifacts.conformance_evidence_path.display()
    );
    if let Some(ifc_path) = artifacts.ifc_conformance_evidence_path {
        println!("ifc ifc_conformance_evidence={}", ifc_path.display());
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delivered_fixture_report_must_match_every_row_and_counter() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/conformance/ifc_corpus/ifc_conformance_assets.json");
        let run = ConformanceRunner::default()
            .run(path, &ConformanceWaiverSet::default())
            .unwrap();
        let root = std::env::temp_dir().join(format!(
            "ifc-collection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let file = ConformanceEvidenceCollector::new(&root)
            .unwrap()
            .collect(&run)
            .unwrap()
            .ifc_conformance_evidence_path
            .unwrap();
        let metrics = read_ifc_summary_metrics(&file, &run).unwrap();
        assert_eq!(metrics.benign_total, 100);
        assert_eq!(metrics.exfil_total, 80);
        assert_eq!(metrics.declassify_total, 30);
        let original = fs::read_to_string(&file).unwrap();
        let field = "\"false_negative_count\":0";
        for (index, replacement) in [
            "\"other\":0",
            "\"false_negative_count\":false",
            "\"false_negative_count\":18446744073709551616",
            "\"false_negative_count\":1,\"false_negative_count\":0",
        ]
        .iter()
        .enumerate()
        {
            let edited = root.join(format!("counter-{index}.jsonl"));
            fs::write(&edited, original.replacen(field, replacement, 1)).unwrap();
            assert!(read_ifc_summary_metrics(&edited, &run).is_err());
        }
        let truncated = root.join("missing-tail.jsonl");
        fs::write(&truncated, original.lines().next().unwrap()).unwrap();
        assert!(read_ifc_summary_metrics(&truncated, &run).is_err());
        let mut other = run.clone();
        other.logs[0].trace_id.push_str("-other");
        assert!(read_ifc_summary_metrics(&file, &other).is_err());
    }
}
