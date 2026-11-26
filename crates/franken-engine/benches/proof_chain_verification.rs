#![forbid(unsafe_code)]

//! EE.3 — Criterion benchmark comparing naive O(N) proof-chain verification
//! against EE.2 content-hashed memoized O(log K) verification across chains
//! of 10, 100, 500, and 1,000 optimization passes (`bd-cixqu.31.3`).
//!
//! When `PROOF_CHAIN_VERIFICATION_REPORT_DIR` is set, also emits a structured
//! scaling report (`report.json`, `summary.md`, `events.jsonl`,
//! `fingerprint.json`) and enforces the empirical O(N^0.3) scaling regression
//! bound on the optimized memoized path.

use std::env;
use std::fs;
use std::hint::black_box;
use std::path::Path;
use std::time::Instant;

use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::proof_chain_composition::{PassProof, ProofChain, ProofDerivationCache};
use frankenengine_engine::security_epoch::SecurityEpoch;
use serde::Serialize;

const REPORT_SCHEMA_VERSION: &str = "franken-engine.proof-chain-verification-scaling.v1";
const CHAIN_LENGTHS: &[usize] = &[10, 100, 500, 1_000];
const CACHE_POPULATION_ENTRIES: usize = 256;
const PACK_VERSION: &str = "opt-pack-ee3-v1";
/// 100^0.3 * 1_000_000 = 3_981_071.7...; ratio ceiling between N=1000 and N=10.
const MAX_SUBLINEAR_RATIO_MILLIONTHS: u128 = 3_981_072;
/// Fixed noise allowance (ns) so sub-microsecond BTreeMap lookups on quiet vs
/// noisy cores do not false-fail on nanosecond clock quantization.
const MEASUREMENT_NOISE_FLOOR_NS: u128 = 250;

#[derive(Debug, Clone, Serialize)]
struct ScalingPoint {
    chain_length: usize,
    rounds: usize,
    baseline_total_ns: u128,
    optimized_total_ns: u128,
    baseline_ns_per_verify: u128,
    optimized_ns_per_verify: u128,
    speedup_millionths: u128,
    chain_content_hash: String,
}

#[derive(Debug, Clone, Serialize)]
struct ScalingReport {
    schema_version: String,
    bead_id: String,
    pack_version: String,
    cache_entries: usize,
    max_allowed_1000_over_10_ratio_millionths: u128,
    observed_1000_over_10_ratio_millionths: u128,
    scaling_bound_passed: bool,
    points: Vec<ScalingPoint>,
}

fn state_hash(tag: &str, index: usize) -> ContentHash {
    ContentHash::compute(format!("ee3:{tag}:state:{index}").as_bytes())
}

fn artifact_hash(tag: &str, index: usize) -> ContentHash {
    ContentHash::compute(format!("ee3:{tag}:artifact:{index}").as_bytes())
}

fn build_chain(tag: &str, pass_count: usize) -> ProofChain {
    let epoch = SecurityEpoch::from_raw(1);
    let mut passes = Vec::with_capacity(pass_count);
    for idx in 0..pass_count {
        passes.push(PassProof {
            pass_id: format!("opt_pass_{idx:04}"),
            precondition_hash: state_hash(tag, idx),
            postcondition_hash: state_hash(tag, idx + 1),
            proof_artifact_ref: artifact_hash(tag, idx),
            epoch,
        });
    }
    ProofChain::try_from_passes(passes).expect("synthetic chain must be structurally valid")
}

struct LookupTarget {
    pass_count: usize,
    pre: ContentHash,
    opt_id: String,
    post: ContentHash,
    expected_hash: ContentHash,
}

fn build_populated_cache(
    chains: &[(usize, ProofChain)],
) -> (ProofDerivationCache, Vec<LookupTarget>) {
    let mut cache = ProofDerivationCache::new(PACK_VERSION);
    for filler in 0..CACHE_POPULATION_ENTRIES {
        let filler_chain = build_chain(&format!("filler_{filler}"), 4);
        cache
            .insert_chain(format!("filler_opt_{filler}"), filler_chain)
            .expect("filler chain inserts cleanly");
    }
    let mut lookup_keys = Vec::with_capacity(chains.len());
    for (n, chain) in chains {
        let opt_id = format!("chain_pipeline_{n}");
        let start = *chain.start_precondition().expect("non-empty chain");
        let end = *chain.end_postcondition().expect("non-empty chain");
        let hash = chain.content_hash();
        cache
            .insert_chain(opt_id.clone(), chain.clone())
            .expect("benchmark chain inserts cleanly");
        lookup_keys.push(LookupTarget {
            pass_count: *n,
            pre: start,
            opt_id,
            post: end,
            expected_hash: hash,
        });
    }
    (cache, lookup_keys)
}

fn verify_naive(chain: &ProofChain) -> ContentHash {
    chain.verify().expect("valid chain verifies");
    chain.content_hash()
}

fn verify_memoized(
    cache: &ProofDerivationCache,
    pre: &ContentHash,
    opt_id: &str,
    expected_len: usize,
    expected_post: &ContentHash,
    expected_hash: &ContentHash,
) -> ContentHash {
    let entry = cache
        .get(pre, opt_id)
        .expect("memoized derivation must hit cache");
    assert_eq!(entry.optimization_pack_version, PACK_VERSION);
    assert_eq!(entry.pass_count, expected_len);
    assert_eq!(entry.post_state_hash, *expected_post);
    assert_eq!(entry.proof_chain_hash, *expected_hash);
    entry.proof_chain_hash
}

fn measure_scaling_and_emit_report(report_dir: &Path) {
    fs::create_dir_all(report_dir).expect("create EE.3 scaling report directory");
    let chains: Vec<(usize, ProofChain)> = CHAIN_LENGTHS
        .iter()
        .map(|&n| (n, build_chain(&format!("scale_{n}"), n)))
        .collect();
    let (cache, keys) = build_populated_cache(&chains);

    let mut points = Vec::with_capacity(chains.len());
    let mut events = Vec::new();
    for ((n, chain), target) in chains.iter().zip(keys.iter()) {
        assert_eq!(*n, target.pass_count);
        let rounds: usize = if *n >= 500 { 200 } else { 1_000 };
        let baseline_start = Instant::now();
        for _ in 0..rounds {
            let digest = verify_naive(black_box(chain));
            black_box(digest);
        }
        let baseline_total_ns = baseline_start.elapsed().as_nanos();

        let opt_rounds = rounds * 10;
        let opt_start = Instant::now();
        for _ in 0..opt_rounds {
            let digest = verify_memoized(
                black_box(&cache),
                black_box(&target.pre),
                black_box(&target.opt_id),
                *n,
                black_box(&target.post),
                black_box(&target.expected_hash),
            );
            black_box(digest);
        }
        let optimized_total_ns = opt_start.elapsed().as_nanos();

        let baseline_ns_per_verify = baseline_total_ns / rounds as u128;
        let optimized_ns_per_verify = optimized_total_ns / opt_rounds as u128;
        let speedup_millionths = baseline_ns_per_verify
            .saturating_mul(1_000_000)
            .checked_div(optimized_ns_per_verify.max(1))
            .unwrap_or(0);

        events.push(serde_json::json!({
            "schema_version": "franken-engine.proof-chain-verification-event.v1",
            "trace_id": "trace-ee3-proof-chain-verification",
            "decision_id": format!("decision-ee3-n-{n}"),
            "policy_id": "policy-ee3-scaling-v1",
            "component": "proof_chain_verification_bench",
            "event": "chain_scaling_measured",
            "outcome": "pass",
            "chain_length": n,
            "baseline_ns_per_verify": baseline_ns_per_verify,
            "optimized_ns_per_verify": optimized_ns_per_verify,
            "speedup_millionths": speedup_millionths,
        }));

        points.push(ScalingPoint {
            chain_length: *n,
            rounds,
            baseline_total_ns,
            optimized_total_ns,
            baseline_ns_per_verify,
            optimized_ns_per_verify,
            speedup_millionths,
            chain_content_hash: target.expected_hash.to_hex(),
        });
    }

    let n10 = points
        .iter()
        .find(|p| p.chain_length == 10)
        .expect("N=10 point");
    let n1000 = points
        .iter()
        .find(|p| p.chain_length == 1_000)
        .expect("N=1000 point");
    let denom = n10.optimized_ns_per_verify.max(MEASUREMENT_NOISE_FLOOR_NS);
    let numer = n1000
        .optimized_ns_per_verify
        .max(MEASUREMENT_NOISE_FLOOR_NS);
    let observed_ratio = numer.saturating_mul(1_000_000) / denom;
    let scaling_bound_passed = observed_ratio <= MAX_SUBLINEAR_RATIO_MILLIONTHS;

    let report = ScalingReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        bead_id: "bd-cixqu.31.3".to_string(),
        pack_version: PACK_VERSION.to_string(),
        cache_entries: cache.len(),
        max_allowed_1000_over_10_ratio_millionths: MAX_SUBLINEAR_RATIO_MILLIONTHS,
        observed_1000_over_10_ratio_millionths: observed_ratio,
        scaling_bound_passed,
        points,
    };

    let report_json = serde_json::to_string_pretty(&report).expect("serialize scaling report");
    fs::write(report_dir.join("report.json"), format!("{report_json}\n"))
        .expect("write report.json");

    let mut events_buf = String::new();
    for ev in &events {
        events_buf.push_str(&serde_json::to_string(ev).expect("serialize event"));
        events_buf.push('\n');
    }
    fs::write(report_dir.join("events.jsonl"), events_buf).expect("write events.jsonl");

    let mut summary = String::from("# EE.3 Proof Chain Verification Scaling Report\n\n");
    summary.push_str("| Passes (N) | Baseline O(N) ns | Memoized O(log K) ns | Speedup |\n");
    summary.push_str("|---:|---:|---:|---:|\n");
    for p in &report.points {
        let whole = p.speedup_millionths / 1_000_000;
        let frac = (p.speedup_millionths % 1_000_000) / 10_000;
        summary.push_str(&format!(
            "| {} | {} | {} | {}.{:02}x |\n",
            p.chain_length, p.baseline_ns_per_verify, p.optimized_ns_per_verify, whole, frac
        ));
    }
    fs::write(report_dir.join("summary.md"), summary).expect("write summary.md");

    let fingerprint = serde_json::json!({
        "schema_version": "franken-engine.proof-chain-verification-fingerprint.v1",
        "report_sha256": ContentHash::compute(report_json.as_bytes()).to_hex(),
        "scaling_bound_passed": scaling_bound_passed,
    });
    fs::write(
        report_dir.join("fingerprint.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&fingerprint).expect("serialize fingerprint")
        ),
    )
    .expect("write fingerprint.json");

    assert!(
        scaling_bound_passed,
        "EE.3 scaling regression: optimized 1000-pass / 10-pass ratio {} millionths exceeded O(N^0.3) ceiling {}",
        observed_ratio, MAX_SUBLINEAR_RATIO_MILLIONTHS
    );
}

fn bench_proof_chain_verification(c: &mut Criterion) {
    let chains: Vec<(usize, ProofChain)> = CHAIN_LENGTHS
        .iter()
        .map(|&n| (n, build_chain(&format!("bench_{n}"), n)))
        .collect();
    let (cache, keys) = build_populated_cache(&chains);

    let mut group = c.benchmark_group("proof_chain_verification");
    for ((n, chain), target) in chains.iter().zip(keys.iter()) {
        assert_eq!(*n, target.pass_count);
        group.throughput(Throughput::Elements(*n as u64));
        group.bench_with_input(
            BenchmarkId::new("baseline_unmemoized", n),
            chain,
            |b, ch| {
                b.iter(|| verify_naive(black_box(ch)));
            },
        );
        group.bench_with_input(
            BenchmarkId::new("optimized_memoized", n),
            n,
            |b, &pass_count| {
                b.iter(|| {
                    verify_memoized(
                        black_box(&cache),
                        black_box(&target.pre),
                        black_box(&target.opt_id),
                        pass_count,
                        black_box(&target.post),
                        black_box(&target.expected_hash),
                    )
                });
            },
        );
    }
    group.finish();

    if let Ok(report_dir) = env::var("PROOF_CHAIN_VERIFICATION_REPORT_DIR")
        && !report_dir.trim().is_empty()
    {
        measure_scaling_and_emit_report(Path::new(&report_dir));
    }
}

criterion_group!(benches, bench_proof_chain_verification);
criterion_main!(benches);
