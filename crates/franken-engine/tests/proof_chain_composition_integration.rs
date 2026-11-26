#![forbid(unsafe_code)]

//! Integration tests for Track EE proof-chain composition, EE.2 content-hashed
//! memoization, and EE.3 1,000-pass scaling invariants (`bd-cixqu.31.3`).

use std::time::Instant;

use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::proof_chain_composition::{
    ChainError, MemoizedProofDerivation, PassProof, ProofChain, ProofDerivationCache,
    ProofDerivationCacheError, ProofDerivationCacheKey,
};
use frankenengine_engine::security_epoch::SecurityEpoch;

fn state_hash(tag: &str, idx: usize) -> ContentHash {
    ContentHash::compute(format!("ee3-int:{tag}:state:{idx}").as_bytes())
}

fn artifact_hash(tag: &str, idx: usize) -> ContentHash {
    ContentHash::compute(format!("ee3-int:{tag}:artifact:{idx}").as_bytes())
}

fn make_pass(tag: &str, idx: usize) -> PassProof {
    PassProof {
        pass_id: format!("pass_{tag}_{idx:04}"),
        precondition_hash: state_hash(tag, idx),
        postcondition_hash: state_hash(tag, idx + 1),
        proof_artifact_ref: artifact_hash(tag, idx),
        epoch: SecurityEpoch::from_raw(1),
    }
}

fn build_chain(tag: &str, count: usize) -> ProofChain {
    let passes = (0..count).map(|i| make_pass(tag, i)).collect();
    ProofChain::try_from_passes(passes).expect("valid synthetic chain")
}

fn build_slice(tag: &str, start: usize, end: usize) -> ProofChain {
    let passes = (start..end).map(|i| make_pass(tag, i)).collect();
    ProofChain::try_from_passes(passes).expect("valid chain slice")
}

fn check_sublinear_ratio(n10_ns: u128, n1000_ns: u128) -> bool {
    const NOISE_FLOOR_NS: u128 = 250;
    const MAX_RATIO_MILLIONTHS: u128 = 3_981_072; // 100^0.3 * 1e6
    let denom = n10_ns.max(NOISE_FLOOR_NS);
    let numer = n1000_ns.max(NOISE_FLOOR_NS);
    numer.saturating_mul(1_000_000) / denom <= MAX_RATIO_MILLIONTHS
}

#[test]
fn ee3_ten_pass_chain_builds_and_verifies() {
    let chain = build_chain("n10", 10);
    assert_eq!(chain.len(), 10);
    assert!(!chain.is_empty());
    assert_eq!(chain.start_precondition(), Some(&state_hash("n10", 0)));
    assert_eq!(chain.end_postcondition(), Some(&state_hash("n10", 10)));
    chain.verify().unwrap();
}

#[test]
fn ee3_hundred_pass_chain_builds_and_verifies() {
    let chain = build_chain("n100", 100);
    assert_eq!(chain.len(), 100);
    assert_eq!(chain.start_precondition(), Some(&state_hash("n100", 0)));
    assert_eq!(chain.end_postcondition(), Some(&state_hash("n100", 100)));
    chain.verify().unwrap();
}

#[test]
fn ee3_five_hundred_pass_chain_builds_and_verifies() {
    let chain = build_chain("n500", 500);
    assert_eq!(chain.len(), 500);
    assert_eq!(chain.start_precondition(), Some(&state_hash("n500", 0)));
    assert_eq!(chain.end_postcondition(), Some(&state_hash("n500", 500)));
    chain.verify().unwrap();
}

#[test]
fn ee3_thousand_pass_chain_builds_and_verifies() {
    let chain = build_chain("n1000", 1_000);
    assert_eq!(chain.len(), 1_000);
    assert_eq!(chain.start_precondition(), Some(&state_hash("n1000", 0)));
    assert_eq!(chain.end_postcondition(), Some(&state_hash("n1000", 1_000)));
    chain.verify().unwrap();
}

#[test]
fn ee3_composition_is_associative_across_thousand_passes() {
    let a = build_slice("assoc", 0, 300);
    let b = build_slice("assoc", 300, 700);
    let c = build_slice("assoc", 700, 1_000);
    let left = a.compose(&b).unwrap().compose(&c).unwrap();
    let right = a.compose(&b.compose(&c).unwrap()).unwrap();
    assert_eq!(left, right);
    assert_eq!(left.content_hash(), right.content_hash());
    assert_eq!(left.len(), 1_000);
}

#[test]
fn ee3_composition_preserves_empty_left_and_right_identities() {
    let chain = build_chain("id", 25);
    let empty = ProofChain::empty();
    assert_eq!(empty.compose(&chain).unwrap(), chain);
    assert_eq!(chain.compose(&empty).unwrap(), chain);
    assert_eq!(empty.compose(&empty).unwrap(), empty);
}

#[test]
fn ee3_incremental_push_matches_try_from_passes_and_balanced_compose() {
    let batch = build_chain("inc", 64);
    let mut pushed = ProofChain::empty();
    for idx in 0..64 {
        pushed.push(make_pass("inc", idx)).unwrap();
    }
    let left = build_slice("inc", 0, 32);
    let right = build_slice("inc", 32, 64);
    let composed = left.compose(&right).unwrap();
    assert_eq!(batch, pushed);
    assert_eq!(batch, composed);
    assert_eq!(batch.content_hash(), pushed.content_hash());
    assert_eq!(batch.content_hash(), composed.content_hash());
}

#[test]
fn ee3_push_rejects_mismatched_boundary_without_mutating_chain() {
    let mut chain = build_chain("push_err", 10);
    let before_hash = chain.content_hash();
    let mut bad = make_pass("push_err", 10);
    bad.precondition_hash = ContentHash::compute(b"tampered-pre");
    let err = chain.push(bad).unwrap_err();
    assert!(matches!(err, ChainError::BoundaryMismatch { .. }));
    assert_eq!(chain.len(), 10);
    assert_eq!(chain.content_hash(), before_hash);
}

#[test]
fn ee3_compose_rejects_boundary_gap() {
    let a = build_slice("gap", 0, 10);
    let c = build_slice("gap", 11, 20);
    let err = a.compose(&c).unwrap_err();
    assert!(matches!(err, ChainError::BoundaryMismatch { .. }));
}

#[test]
fn ee3_try_from_passes_rejects_interior_break_in_large_chain() {
    let mut passes: Vec<PassProof> = (0..250).map(|i| make_pass("brk", i)).collect();
    passes[125].precondition_hash = ContentHash::compute(b"broken-interior");
    let err = ProofChain::try_from_passes(passes).unwrap_err();
    assert!(matches!(
        err,
        ChainError::BoundaryMismatch { ref pass_id, .. } if pass_id == "pass_brk_0125"
    ));
}

#[test]
fn ee3_deserialized_tampered_chain_fails_verify_at_head_middle_and_tail() {
    for tamper_idx in [1usize, 500, 999] {
        let chain = build_chain("tamper", 1_000);
        let mut raw: serde_json::Value = serde_json::to_value(&chain).unwrap();
        let bogus_hash = serde_json::to_value(ContentHash::compute(b"tampered-boundary")).unwrap();
        raw["passes"][tamper_idx]["precondition_hash"] = bogus_hash;
        let tampered: ProofChain = serde_json::from_value(raw).unwrap();
        assert!(
            matches!(tampered.verify(), Err(ChainError::BoundaryMismatch { .. })),
            "tamper at pass {tamper_idx} must fail verify()"
        );
    }
}

#[test]
fn ee3_content_hash_is_sensitive_to_single_artifact_ref_change_in_1000_passes() {
    let clean = build_chain("art", 1_000);
    let mut passes = clean.passes().to_vec();
    passes[777].proof_artifact_ref = ContentHash::compute(b"substituted-artifact");
    let mutated = ProofChain::try_from_passes(passes).unwrap();
    assert_ne!(clean.content_hash(), mutated.content_hash());
}

#[test]
fn ee3_content_hash_is_sensitive_to_pass_id_change() {
    let clean = build_chain("pid", 50);
    let mut passes = clean.passes().to_vec();
    passes[25].pass_id = "renamed_pass".to_string();
    let mutated = ProofChain::try_from_passes(passes).unwrap();
    assert_ne!(clean.content_hash(), mutated.content_hash());
}

#[test]
fn ee3_content_hash_is_deterministic_across_independent_constructions() {
    let a = build_chain("det", 1_000);
    let b = build_chain("det", 1_000);
    assert_eq!(a.content_hash(), b.content_hash());
}

#[test]
fn ee3_empty_chain_has_canonical_empty_hash() {
    assert_eq!(
        ProofChain::empty().content_hash(),
        ContentHash::compute(b"")
    );
}

#[test]
fn ee3_cache_inserts_and_hits_1000_pass_derivation() {
    let chain = build_chain("cache1000", 1_000);
    let pre = *chain.start_precondition().unwrap();
    let post = *chain.end_postcondition().unwrap();
    let expected_hash = chain.content_hash();

    let mut cache = ProofDerivationCache::new("pack-v1");
    let inserted = cache.insert_chain("pipeline-1000", chain).unwrap();
    assert_eq!(inserted.pass_count, 1_000);
    assert_eq!(inserted.post_state_hash, post);
    assert_eq!(inserted.proof_chain_hash, expected_hash);
    assert_eq!(inserted.optimization_pack_version, "pack-v1");

    let hit = cache.get(&pre, "pipeline-1000").expect("cache hit");
    assert_eq!(*hit, inserted);
    assert!(cache.contains_key(&pre, "pipeline-1000"));
}

#[test]
fn ee3_cache_misses_on_wrong_pre_state_or_wrong_optimization_id() {
    let chain = build_chain("miss", 20);
    let pre = *chain.start_precondition().unwrap();
    let mut cache = ProofDerivationCache::new("pack-v1");
    cache.insert_chain("opt-a", chain).unwrap();

    assert!(cache.get(&pre, "opt-b").is_none());
    assert!(
        cache
            .get(&ContentHash::compute(b"other-pre"), "opt-a")
            .is_none()
    );
    assert!(!cache.contains_key(&pre, "opt-b"));
}

#[test]
fn ee3_cache_distinguishes_multiple_optimizations_on_same_pre_state() {
    let epoch = SecurityEpoch::from_raw(1);
    let shared_pre = ContentHash::compute(b"shared-pre");
    let chain_a = ProofChain::single(PassProof {
        pass_id: "fold".to_string(),
        precondition_hash: shared_pre,
        postcondition_hash: ContentHash::compute(b"post-a"),
        proof_artifact_ref: ContentHash::compute(b"art-a"),
        epoch,
    });
    let chain_b = ProofChain::single(PassProof {
        pass_id: "inline".to_string(),
        precondition_hash: shared_pre,
        postcondition_hash: ContentHash::compute(b"post-b"),
        proof_artifact_ref: ContentHash::compute(b"art-b"),
        epoch,
    });

    let mut cache = ProofDerivationCache::new("pack-v1");
    cache.insert_chain("opt-fold", chain_a.clone()).unwrap();
    cache.insert_chain("opt-inline", chain_b.clone()).unwrap();
    assert_eq!(cache.len(), 2);
    assert_eq!(
        cache.get(&shared_pre, "opt-fold").unwrap().proof_chain_hash,
        chain_a.content_hash()
    );
    assert_eq!(
        cache
            .get(&shared_pre, "opt-inline")
            .unwrap()
            .proof_chain_hash,
        chain_b.content_hash()
    );
}

#[test]
fn ee3_cache_rejects_empty_chain() {
    let mut cache = ProofDerivationCache::new("pack-v1");
    let err = cache
        .insert_chain("opt-empty", ProofChain::empty())
        .unwrap_err();
    assert_eq!(err, ProofDerivationCacheError::EmptyProofChain);
    assert!(cache.is_empty());
}

#[test]
fn ee3_cache_rejects_blank_optimization_id() {
    let mut cache = ProofDerivationCache::new("pack-v1");
    let err = cache
        .insert_chain("   ", build_chain("blank", 3))
        .unwrap_err();
    assert_eq!(err, ProofDerivationCacheError::EmptyOptimizationId);
    assert!(cache.is_empty());
}

#[test]
fn ee3_cache_rejects_corrupted_chain_before_storing() {
    let chain = build_chain("corrupt", 5);
    let mut raw: serde_json::Value = serde_json::to_value(&chain).unwrap();
    raw["passes"][3]["precondition_hash"] =
        serde_json::to_value(ContentHash::compute(b"bad-pre")).unwrap();
    let corrupted: ProofChain = serde_json::from_value(raw).unwrap();
    let mut cache = ProofDerivationCache::new("pack-v1");
    let err = cache.insert_chain("opt-corrupt", corrupted).unwrap_err();
    assert!(matches!(err, ProofDerivationCacheError::Chain(_)));
    assert!(cache.is_empty());
}

#[test]
fn ee3_cache_pack_version_bump_invalidates_all_entries() {
    let mut cache = ProofDerivationCache::new("pack-v1");
    let c1 = build_chain("bump1", 10);
    let c2 = build_chain("bump2", 100);
    let pre1 = *c1.start_precondition().unwrap();
    let pre2 = *c2.start_precondition().unwrap();
    cache.insert_chain("opt-1", c1).unwrap();
    cache.insert_chain("opt-2", c2).unwrap();
    assert_eq!(cache.len(), 2);

    assert!(!cache.invalidate_on_pack_version_bump("pack-v1"));
    assert_eq!(cache.len(), 2);

    assert!(cache.invalidate_on_pack_version_bump("pack-v2"));
    assert_eq!(cache.optimization_pack_version(), "pack-v2");
    assert!(cache.is_empty());
    assert!(cache.get(&pre1, "opt-1").is_none());
    assert!(cache.get(&pre2, "opt-2").is_none());
}

#[test]
fn ee3_cache_accepts_reinsertion_after_pack_version_bump() {
    let mut cache = ProofDerivationCache::new("pack-v1");
    let chain = build_chain("reinsert", 50);
    let pre = *chain.start_precondition().unwrap();
    cache.insert_chain("opt", chain.clone()).unwrap();
    assert!(cache.invalidate_on_pack_version_bump("pack-v2"));
    let entry = cache.insert_chain("opt", chain).unwrap();
    assert_eq!(entry.optimization_pack_version, "pack-v2");
    assert_eq!(
        cache.get(&pre, "opt").unwrap().optimization_pack_version,
        "pack-v2"
    );
}

#[test]
fn ee3_cache_clear_preserves_pack_version() {
    let mut cache = ProofDerivationCache::new("pack-sticky");
    cache.insert_chain("opt", build_chain("clr", 5)).unwrap();
    cache.clear();
    assert!(cache.is_empty());
    assert_eq!(cache.optimization_pack_version(), "pack-sticky");
}

#[test]
fn ee3_cache_overwrites_existing_key_deterministically() {
    let epoch = SecurityEpoch::from_raw(1);
    let pre = ContentHash::compute(b"overwrite-pre");
    let c1 = ProofChain::single(PassProof {
        pass_id: "v1".to_string(),
        precondition_hash: pre,
        postcondition_hash: ContentHash::compute(b"post-1"),
        proof_artifact_ref: ContentHash::compute(b"art-1"),
        epoch,
    });
    let c2 = ProofChain::single(PassProof {
        pass_id: "v2".to_string(),
        precondition_hash: pre,
        postcondition_hash: ContentHash::compute(b"post-2"),
        proof_artifact_ref: ContentHash::compute(b"art-2"),
        epoch,
    });
    let mut cache = ProofDerivationCache::new("pack-v1");
    cache.insert_chain("same-opt", c1).unwrap();
    cache.insert_chain("same-opt", c2.clone()).unwrap();
    assert_eq!(cache.len(), 1);
    assert_eq!(
        cache.get(&pre, "same-opt").unwrap().proof_chain_hash,
        c2.content_hash()
    );
}

#[test]
fn ee3_cache_serde_roundtrip_preserves_all_entries_and_order() {
    let mut cache = ProofDerivationCache::new("pack-serde");
    let mut expected = Vec::new();
    for &n in &[10usize, 100, 500, 1_000] {
        let chain = build_chain(&format!("serde_{n}"), n);
        let pre = *chain.start_precondition().unwrap();
        let opt = format!("opt-{n}");
        let entry = cache.insert_chain(opt.clone(), chain).unwrap();
        expected.push((pre, opt, entry));
    }
    let json = serde_json::to_string(&cache).unwrap();
    let decoded: ProofDerivationCache = serde_json::from_str(&json).unwrap();
    assert_eq!(cache, decoded);
    for (pre, opt, entry) in expected {
        assert_eq!(decoded.get(&pre, &opt), Some(&entry));
    }
}

#[test]
fn ee3_thousand_pass_chain_serde_roundtrip_preserves_content_hash() {
    let chain = build_chain("serde1000", 1_000);
    let json = serde_json::to_string(&chain).unwrap();
    let decoded: ProofChain = serde_json::from_str(&json).unwrap();
    assert_eq!(chain, decoded);
    assert_eq!(chain.content_hash(), decoded.content_hash());
    decoded.verify().unwrap();
}

#[test]
fn ee3_cache_key_ordering_is_total_and_deterministic() {
    let k1 = ProofDerivationCacheKey::new(ContentHash::compute(b"a"), "opt-1");
    let k2 = ProofDerivationCacheKey::new(ContentHash::compute(b"a"), "opt-2");
    let k3 = ProofDerivationCacheKey::new(ContentHash::compute(b"b"), "opt-1");
    assert!(k1 < k2);
    assert_ne!(k1, k3);
    assert_eq!(k1.cmp(&k1), std::cmp::Ordering::Equal);
}

#[test]
fn ee3_memoized_derivation_serde_roundtrip() {
    let mut cache = ProofDerivationCache::new("pack-entry");
    let entry: MemoizedProofDerivation = cache
        .insert_chain("opt-entry", build_chain("entry", 12))
        .unwrap();
    let json = serde_json::to_string(&entry).unwrap();
    let decoded: MemoizedProofDerivation = serde_json::from_str(&json).unwrap();
    assert_eq!(entry, decoded);
}

#[test]
fn ee3_error_display_messages_are_actionable() {
    let c_err = ChainError::BoundaryMismatch {
        expected_precondition: ContentHash::compute(b"e"),
        found_precondition: ContentHash::compute(b"f"),
        pass_id: "pass_x".to_string(),
    };
    assert!(c_err.to_string().contains("pass_x"));
    assert!(
        ProofDerivationCacheError::EmptyProofChain
            .to_string()
            .contains("empty proof chain")
    );
    assert!(
        ProofDerivationCacheError::EmptyOptimizationId
            .to_string()
            .contains("non-empty")
    );
    assert!(
        ProofDerivationCacheError::from(c_err)
            .to_string()
            .contains("pass_x")
    );
}

#[test]
fn ee3_scaling_bound_check_accepts_sublinear_and_rejects_linear_regression() {
    // Sublinear / constant-time O(log K) lookups: N=10 -> 300ns, N=1000 -> 450ns (1.5x < 3.98x).
    assert!(check_sublinear_ratio(300, 450));
    // Simulated O(N) regression: N=10 -> 500ns, N=1000 -> 50_000ns (100x >> 3.98x).
    assert!(!check_sublinear_ratio(500, 50_000));
    // Simulated O(N^0.5) regression: N=10 -> 1_000ns, N=1000 -> 10_000ns (10x > 3.98x).
    assert!(!check_sublinear_ratio(1_000, 10_000));
}

#[test]
fn ee3_memoized_lookup_matches_1000_pass_naive_and_stays_faster() {
    let chain_10 = build_chain("perf10", 10);
    let chain_1000 = build_chain("perf1000", 1_000);
    let pre_10 = *chain_10.start_precondition().unwrap();
    let pre_1000 = *chain_1000.start_precondition().unwrap();
    let hash_10 = chain_10.content_hash();
    let hash_1000 = chain_1000.content_hash();

    let mut cache = ProofDerivationCache::new("pack-perf");
    for idx in 0..128 {
        cache
            .insert_chain(format!("bg_{idx}"), build_chain(&format!("bg_{idx}"), 4))
            .unwrap();
    }
    cache.insert_chain("chain_10", chain_10).unwrap();
    cache
        .insert_chain("chain_1000", chain_1000.clone())
        .unwrap();

    // Verify exact parity between naive full walk and memoized lookup.
    chain_1000.verify().unwrap();
    let naive_hash = chain_1000.content_hash();
    let cached_1000 = cache.get(&pre_1000, "chain_1000").unwrap();
    assert_eq!(cached_1000.proof_chain_hash, naive_hash);
    assert_eq!(cached_1000.proof_chain_hash, hash_1000);
    assert_eq!(cached_1000.pass_count, 1_000);

    // Measure naive 1000-pass walk vs memoized lookup across 50 iterations.
    let rounds = 50usize;
    let t_naive = Instant::now();
    for _ in 0..rounds {
        chain_1000.verify().unwrap();
        assert_eq!(chain_1000.content_hash(), hash_1000);
    }
    let naive_ns = t_naive.elapsed().as_nanos();

    let t_memo_10 = Instant::now();
    for _ in 0..rounds {
        assert_eq!(
            cache.get(&pre_10, "chain_10").unwrap().proof_chain_hash,
            hash_10
        );
    }
    let memo_10_ns = t_memo_10.elapsed().as_nanos();

    let t_memo_1000 = Instant::now();
    for _ in 0..rounds {
        assert_eq!(
            cache.get(&pre_1000, "chain_1000").unwrap().proof_chain_hash,
            hash_1000
        );
    }
    let memo_1000_ns = t_memo_1000.elapsed().as_nanos();

    assert!(
        memo_1000_ns < naive_ns,
        "memoized 1000-pass lookup ({memo_1000_ns}ns) must be strictly faster than naive 1000-pass walk ({naive_ns}ns)"
    );
    assert!(
        check_sublinear_ratio(memo_10_ns / rounds as u128, memo_1000_ns / rounds as u128),
        "memoized 1000-pass lookup ({}ns/op) vs 10-pass ({}ns/op) exceeded O(N^0.3) bound",
        memo_1000_ns / rounds as u128,
        memo_10_ns / rounds as u128
    );
}
