#![forbid(unsafe_code)]
#![cfg(feature = "governance-surfaces")]

//! Integration tests for Track KK.2 (`bd-cixqu.37.2`) and Track KK.3
//! (`bd-cixqu.37.3`): capacity-saturation termination, Ed25519 fleet-attested
//! saturation receipts, Track U compounding red-team integration, operator
//! emergency override audit trail, and per-defender KL-capacity reporting
//! validated against information-theoretic and minimax bounds.

use std::collections::BTreeMap;

use frankenengine_engine::capacity::{
    AttackRoundObservation, CAPACITY_SATURATION_RECEIPT_SCHEMA_VERSION,
    CapacityBoundedCampaignConfig, DEFENDER_CAPACITY_REPORT_SCHEMA_VERSION, DefenderCapacityError,
    HardnessLevel, KK2_BEAD_ID, KK3_BEAD_ID, KlMathError, PROB_MILLIONTHS, SaturationDetector,
    SaturationDetectorConfig, SaturationDetectorError, SaturationReason, SaturationStatus,
    build_defender_capacity_report, derive_rate_distortion_noise_threshold_microln,
    discrete_kl_divergence_microln, ln_ratio_microln, run_capacity_bounded_campaign,
    total_variation_millionths,
};
use frankenengine_engine::compounding_red_team_campaign::CampaignConfig;
use frankenengine_engine::corpus_promotion::PromotedLedger;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::hierarchical_delta_debug::StepOutcome;
use frankenengine_engine::kl_rate_limited_adversary::{
    AttackClass, KLBudget, KLBudgetParameterization,
};
use frankenengine_engine::signature_preimage::generate_keypair_from_seed;

fn hash_hex(tag: &str) -> String {
    ContentHash::compute(tag.as_bytes()).to_hex()
}

fn default_budget(id: &str) -> KLBudget {
    KLBudgetParameterization::default_v1()
        .allocate_all(id)
        .expect("default parameterization allocates cleanly")
}

fn obs(
    round_index: u64,
    attack_class: AttackClass,
    observed_kl_microln: u64,
    budget_depletion_microln: u64,
    tag: &str,
) -> AttackRoundObservation {
    AttackRoundObservation {
        round_index,
        attack_class,
        observed_kl_microln,
        budget_depletion_microln,
        attack_corpus_hash: hash_hex(tag),
        candidates_explored: 10,
        candidates_promoted: 0,
        timestamp_ns: round_index * 10_000,
    }
}

// ============================================================================
// Theoretical KL-divergence, Pinsker, Gibbs, and Data-Processing Bounds
// ============================================================================

#[test]
fn kk_01_kl_identity_zero_for_equal_distributions() {
    let u = [250_000, 250_000, 250_000, 250_000];
    assert_eq!(discrete_kl_divergence_microln(&u, &u).unwrap(), 0);
}

#[test]
fn kk_02_kl_bernoulli_point_mass_equals_ln_2() {
    let kl = discrete_kl_divergence_microln(&[1_000_000, 0], &[500_000, 500_000]).unwrap();
    assert!((kl as i64 - 693_147).abs() <= 2);
}

#[test]
fn kk_03_kl_k_ary_point_mass_equals_ln_k() {
    // Point mass over 4 outcomes vs uniform => ln(4) = 1.386294 nats
    let kl4 = discrete_kl_divergence_microln(
        &[1_000_000, 0, 0, 0],
        &[250_000, 250_000, 250_000, 250_000],
    )
    .unwrap();
    assert!((kl4 as i64 - 1_386_294).abs() <= 3);

    // Point mass over 8 outcomes vs uniform => ln(8) = 2.079442 nats
    let kl8 =
        discrete_kl_divergence_microln(&[1_000_000, 0, 0, 0, 0, 0, 0, 0], &[125_000; 8]).unwrap();
    assert!((kl8 as i64 - 2_079_442).abs() <= 4);
}

#[test]
fn kk_04_kl_asymmetry_verified_against_closed_form() {
    // P = (0.9, 0.1), Q = (0.5, 0.5):
    // KL(P||Q) = 0.9*ln(1.8) + 0.1*ln(0.2) = 0.529008 - 0.160944 = 0.368064 nats
    let kl_pq = discrete_kl_divergence_microln(&[900_000, 100_000], &[500_000, 500_000]).unwrap();
    assert!((kl_pq as i64 - 368_064).abs() <= 4);

    // KL(Q||P) = 0.5*ln(5/9) + 0.5*ln(5) = -0.293893 + 0.804719 = 0.510826 nats
    let kl_qp = discrete_kl_divergence_microln(&[500_000, 500_000], &[900_000, 100_000]).unwrap();
    assert!((kl_qp as i64 - 510_826).abs() <= 4);
    assert!(kl_qp > kl_pq);
}

#[test]
fn kk_05_pinsker_inequality_holds_across_diverse_distributions() {
    let cases = [
        ([600_000u64, 400_000], [500_000u64, 500_000]),
        ([950_000, 50_000], [500_000, 500_000]),
        ([10_000, 990_000], [500_000, 500_000]),
        ([510_000, 490_000], [500_000, 500_000]),
    ];
    for (p, q) in cases {
        let kl = discrete_kl_divergence_microln(&p, &q).unwrap();
        let tv = total_variation_millionths(&p, &q).unwrap();
        let pinsker =
            (2u128 * u128::from(tv) * u128::from(tv) / u128::from(PROB_MILLIONTHS)) as u64;
        assert!(
            pinsker <= kl,
            "Pinsker violated: 2*TV^2={pinsker} > KL={kl}"
        );
    }
}

#[test]
fn kk_06_data_processing_inequality_coarsening_never_increases_kl() {
    let p_fine = [500_000, 200_000, 200_000, 100_000];
    let q_fine = [250_000, 250_000, 250_000, 250_000];
    // Merge bins (0,1) and (2,3)
    let p_coarse = [700_000, 300_000];
    let q_coarse = [500_000, 500_000];
    let kl_fine = discrete_kl_divergence_microln(&p_fine, &q_fine).unwrap();
    let kl_coarse = discrete_kl_divergence_microln(&p_coarse, &q_coarse).unwrap();
    assert!(kl_coarse <= kl_fine);
}

#[test]
fn kk_07_ln_ratio_extreme_ratios_stay_accurate() {
    // ln(1000) = 6.907755 nats
    assert!((ln_ratio_microln(1_000, 1).unwrap() - 6_907_755).abs() <= 4);
    // ln(1 / 1000) = -6.907755 nats
    assert!((ln_ratio_microln(1, 1_000).unwrap() + 6_907_755).abs() <= 4);
    // ln(1_000_000) = 13.815511 nats
    assert!((ln_ratio_microln(1_000_000, 1).unwrap() - 13_815_511).abs() <= 5);
}

#[test]
fn kk_08_kl_rejects_zero_reference_support_and_bad_sums() {
    assert!(matches!(
        discrete_kl_divergence_microln(&[500_000, 500_000], &[1_000_000, 0]),
        Err(KlMathError::UnsupportedZeroReferenceMass { index: 1, .. })
    ));
    assert!(matches!(
        discrete_kl_divergence_microln(&[500_000, 500_000], &[500_000, 499_999]),
        Err(KlMathError::InvalidProbabilitySum { label: "Q", .. })
    ));
}

// ============================================================================
// Track KK.2 — Saturation Detector, Receipts, Signatures & Escape Hatch
// ============================================================================

#[test]
fn kk_09_rate_distortion_floor_decreases_monotonically_with_samples() {
    let f100 = derive_rate_distortion_noise_threshold_microln(6, 100).unwrap();
    let f500 = derive_rate_distortion_noise_threshold_microln(6, 500).unwrap();
    let f2000 = derive_rate_distortion_noise_threshold_microln(6, 2_000).unwrap();
    assert!(f100 > f500);
    assert!(f500 > f2000);
}

#[test]
fn kk_10_rate_distortion_floor_increases_monotonically_with_alphabet() {
    let f2 = derive_rate_distortion_noise_threshold_microln(2, 500).unwrap();
    let f6 = derive_rate_distortion_noise_threshold_microln(6, 500).unwrap();
    let f12 = derive_rate_distortion_noise_threshold_microln(12, 500).unwrap();
    assert!(f2 < f6);
    assert!(f6 < f12);
}

#[test]
fn kk_11_noise_floor_respects_explicit_minimum_floor() {
    let cfg = SaturationDetectorConfig::try_new("def-min-floor", 2, 6, 10_000, 12_500).unwrap();
    assert_eq!(cfg.effective_noise_threshold_microln().unwrap(), 12_500);
}

#[test]
fn kk_12_noise_floor_triggers_exact_consecutive_boundary() {
    let cfg = SaturationDetectorConfig::try_new("def-exact", 3, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-exact")).unwrap();

    // Exact boundary gain == noise_threshold (5_000) counts as below-or-equal!
    let d1 = det
        .observe_round(&obs(1, AttackClass::PromptInjection, 5_000, 5_000, "e1"))
        .unwrap();
    assert!(!d1.saturated);
    assert_eq!(d1.consecutive_below_threshold_rounds, 1);

    // Gain == 5_001 (> 5_000) resets counter to 0!
    let d2 = det
        .observe_round(&obs(2, AttackClass::PromptInjection, 10_001, 5_000, "e2"))
        .unwrap();
    assert!(!d2.saturated);
    assert_eq!(d2.consecutive_below_threshold_rounds, 0);

    // Now 3 consecutive rounds with gain <= 5_000 saturate on round 5
    for (r, kl) in [(3, 15_001), (4, 15_001), (5, 18_000)] {
        let d = det
            .observe_round(&obs(
                r,
                AttackClass::PromptInjection,
                kl,
                5_000,
                &format!("e{r}"),
            ))
            .unwrap();
        assert_eq!(d.saturated, r == 5);
    }
}

#[test]
fn kk_13_simultaneous_noise_floor_and_budget_exhaustion_reports_both() {
    let cfg = SaturationDetectorConfig::try_new("def-both", 1, 6, 500, 0).unwrap();
    let mut budget = KLBudget::try_new("b-both", 50_000, 10_000).unwrap();
    budget
        .allocate(AttackClass::PromptInjection, 50_000)
        .unwrap();
    let mut det = SaturationDetector::try_new(cfg, budget).unwrap();

    let dec = det
        .observe_round(&obs(1, AttackClass::PromptInjection, 1_000, 40_000, "both"))
        .unwrap();
    assert!(dec.saturated);
    assert!(matches!(
        dec.saturation_reason,
        Some(SaturationReason::Both { .. })
    ));
}

#[test]
fn kk_14_zero_depletion_observation_uses_saturation_check() {
    let cfg = SaturationDetectorConfig::try_new("def-zero-dep", 2, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-z")).unwrap();
    let before = det.budget().remaining_budget_microln;
    det.observe_round(&obs(1, AttackClass::PromptInjection, 0, 0, "z1"))
        .unwrap();
    assert_eq!(det.budget().remaining_budget_microln, before);
}

#[test]
fn kk_15_receipt_json_matches_schema_contract_fields() {
    let schema_raw = include_str!("../../../docs/schemas/saturation_receipt_v1.json");
    let schema: serde_json::Value = serde_json::from_str(schema_raw).expect("valid schema json");
    let required = schema["required"].as_array().expect("required array");

    let cfg = SaturationDetectorConfig::try_new("def-schema", 1, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-schema")).unwrap();
    det.observe_round(&obs(1, AttackClass::PromptInjection, 2_000, 5_000, "sc1"))
        .unwrap();
    let receipt = det.emit_saturation_receipt().unwrap();
    assert_eq!(
        receipt.schema_version,
        CAPACITY_SATURATION_RECEIPT_SCHEMA_VERSION
    );
    let value = serde_json::to_value(&receipt).unwrap();
    for key in required {
        let k = key.as_str().unwrap();
        assert!(
            value.get(k).is_some(),
            "emitted receipt missing required schema key `{k}`"
        );
    }
}

#[test]
fn kk_16_ed25519_receipt_signature_is_deterministic_and_tamper_evident() {
    let cfg = SaturationDetectorConfig::try_new("def-ed25519", 1, 6, 500, 0).unwrap();
    let mut det1 = SaturationDetector::try_new(cfg.clone(), default_budget("b-ed")).unwrap();
    let mut det2 = SaturationDetector::try_new(cfg, default_budget("b-ed")).unwrap();
    det1.observe_round(&obs(1, AttackClass::PromptInjection, 1_234, 5_000, "ed"))
        .unwrap();
    det2.observe_round(&obs(1, AttackClass::PromptInjection, 1_234, 5_000, "ed"))
        .unwrap();

    let (sk, vk) = generate_keypair_from_seed(&[42; 32]);
    let s1 = det1.emit_signed_saturation_receipt(&sk).unwrap();
    let s2 = det2.emit_signed_saturation_receipt(&sk).unwrap();
    assert_eq!(s1, s2);
    assert!(s1.verify(&vk));

    // Tamper defender_id -> fails
    let mut t1 = s1.clone();
    t1.receipt.defender_id = "evil-defender".to_string();
    assert!(!t1.verify(&vk));

    // Tamper corpus hash -> fails
    let mut t2 = s1.clone();
    t2.receipt.attack_corpus_hash = hash_hex("other-corpus");
    assert!(!t2.verify(&vk));

    // Tamper override audit trail -> fails
    let mut t3 = s1.clone();
    t3.receipt.timestamp_ns += 1;
    assert!(!t3.verify(&vk));
}

#[test]
fn kk_17_multiple_operator_overrides_preserve_ordered_audit_trail() {
    let cfg = SaturationDetectorConfig::try_new("def-ov", 1, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-ov")).unwrap();
    det.observe_round(&obs(1, AttackClass::PromptInjection, 500, 5_000, "ov1"))
        .unwrap();
    assert!(det.should_terminate());

    det.override_saturation("op-1", "first check", &hash_hex("t1"), 20_000)
        .unwrap();
    det.observe_round(&obs(2, AttackClass::PromptInjection, 600, 5_000, "ov2"))
        .unwrap();
    det.override_saturation("op-2", "second check", &hash_hex("t2"), 30_000)
        .unwrap();

    let (sk, vk) = generate_keypair_from_seed(&[99; 32]);
    let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
    assert!(signed.verify(&vk));
    assert_eq!(signed.receipt.override_audit_trail.len(), 2);
    assert_eq!(signed.receipt.override_audit_trail[0].operator_id, "op-1");
    assert_eq!(signed.receipt.override_audit_trail[1].operator_id, "op-2");
}

#[test]
fn kk_18_detector_emits_bd_cixqu_45_structured_log_events() {
    let cfg = SaturationDetectorConfig::try_new("def-log", 2, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-log")).unwrap();
    det.observe_round(&obs(1, AttackClass::CapabilityProbe, 1_000, 5_000, "l1"))
        .unwrap();
    det.observe_round(&obs(2, AttackClass::CapabilityProbe, 1_000, 5_000, "l2"))
        .unwrap();
    assert_eq!(det.log_events().len(), 2);
    assert_eq!(det.log_events()[0].bead_id, KK2_BEAD_ID);
    assert_eq!(det.log_events()[0].event, "round_observed");
    assert_eq!(det.log_events()[1].event, "capacity_saturation_reached");
    assert!(det.log_events()[1].saturated);
}

#[test]
fn kk_19_receipt_serde_roundtrip_preserves_verification() {
    let cfg = SaturationDetectorConfig::try_new("def-serde", 1, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-serde")).unwrap();
    det.observe_round(&obs(1, AttackClass::PrototypePollution, 2_000, 5_000, "sr"))
        .unwrap();
    let (sk, vk) = generate_keypair_from_seed(&[55; 32]);
    let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
    let json = serde_json::to_string_pretty(&signed).unwrap();
    let decoded: frankenengine_engine::capacity::SignedCapacitySaturationReceipt =
        serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, signed);
    assert!(decoded.verify(&vk));
}

// ============================================================================
// Track U + KK.2 + KK.3 Live Compounding Campaign Integration
// ============================================================================

#[test]
fn kk_20_track_u_campaign_terminates_gracefully_on_noise_floor_saturation() {
    let (sk, vk) = generate_keypair_from_seed(&[77; 32]);
    let mut base_campaign = CampaignConfig::default();
    base_campaign.campaign_label = "kk-u-hardened".to_string();
    base_campaign.max_candidates_per_strategy = 2;
    base_campaign.max_mutations_per_base = 1;
    base_campaign.include_obfuscation = false;
    base_campaign.promotion_trials = 2;

    let campaign_cfg = CapacityBoundedCampaignConfig {
        base_campaign,
        detector: SaturationDetectorConfig::try_new("def-track-u-hardened", 2, 6, 500, 0).unwrap(),
        max_rounds: 6,
        round_attack_classes: vec![AttackClass::PromptInjection, AttackClass::AmbientAuthority],
        kl_cost_per_explored_candidate_microln: 2_000,
        kl_gain_per_promoted_bypass_microln: 50_000,
        detection_alpha_millionths: 50_000,
    };

    // Defender rejects all exploits (oracle sees DefectLost => 0 promotions => 0 KL gain)
    let outcome = run_capacity_bounded_campaign(
        &campaign_cfg,
        default_budget("b-track-u"),
        &PromotedLedger::default(),
        &sk,
        |_src| StepOutcome::DefectLost,
    )
    .unwrap();

    assert!(outcome.terminated_by_saturation);
    assert_eq!(outcome.rounds_executed, 2);
    let receipt = outcome.signed_receipt.as_ref().expect("saturation receipt");
    assert!(receipt.verify(&vk));
    assert_eq!(
        outcome.final_report.hardness_level,
        HardnessLevel::InformationTheoreticallyHardened
    );
    assert_eq!(
        outcome.final_report.saturation_status,
        SaturationStatus::Saturated
    );
    assert!(outcome.final_report.has_valid_content_hash());
}

#[test]
fn kk_21_track_u_campaign_terminates_on_kl_budget_exhaustion() {
    let (sk, vk) = generate_keypair_from_seed(&[88; 32]);
    let mut base_campaign = CampaignConfig::default();
    base_campaign.campaign_label = "kk-u-budget".to_string();
    base_campaign.max_candidates_per_strategy = 2;
    base_campaign.max_mutations_per_base = 1;
    base_campaign.include_obfuscation = false;
    base_campaign.promotion_trials = 1;

    let mut budget = KLBudget::try_new("b-tight", 100_000, 20_000).unwrap();
    budget
        .allocate(AttackClass::AmbientAuthority, 100_000)
        .unwrap();

    let campaign_cfg = CapacityBoundedCampaignConfig {
        base_campaign,
        detector: SaturationDetectorConfig::try_new("def-track-u-tight", 10, 6, 500, 0).unwrap(),
        max_rounds: 5,
        round_attack_classes: vec![AttackClass::AmbientAuthority],
        kl_cost_per_explored_candidate_microln: 50_000,
        kl_gain_per_promoted_bypass_microln: 40_000,
        detection_alpha_millionths: 10_000,
    };

    let outcome = run_capacity_bounded_campaign(
        &campaign_cfg,
        budget,
        &PromotedLedger::default(),
        &sk,
        |_src| StepOutcome::DefectPreserved,
    )
    .unwrap();

    assert!(outcome.terminated_by_saturation);
    assert_eq!(outcome.rounds_executed, 1);
    let receipt = outcome.signed_receipt.as_ref().unwrap();
    assert!(receipt.verify(&vk));
    assert_eq!(receipt.receipt.remaining_budget_microln, 0);
}

#[test]
fn kk_22_track_u_campaign_is_byte_deterministic_across_replays() {
    let (sk, _) = generate_keypair_from_seed(&[66; 32]);
    let mut base_campaign = CampaignConfig::default();
    base_campaign.campaign_label = "kk-u-det".to_string();
    base_campaign.max_candidates_per_strategy = 1;
    base_campaign.max_mutations_per_base = 1;
    base_campaign.include_obfuscation = false;
    base_campaign.promotion_trials = 1;

    let cfg = CapacityBoundedCampaignConfig {
        base_campaign,
        detector: SaturationDetectorConfig::try_new("def-det", 2, 6, 500, 0).unwrap(),
        max_rounds: 4,
        round_attack_classes: vec![AttackClass::PromptInjection],
        kl_cost_per_explored_candidate_microln: 1_000,
        kl_gain_per_promoted_bypass_microln: 10_000,
        detection_alpha_millionths: 50_000,
    };

    let run1 = run_capacity_bounded_campaign(
        &cfg,
        default_budget("b-det"),
        &PromotedLedger::default(),
        &sk,
        |_src| StepOutcome::DefectLost,
    )
    .unwrap();
    let run2 = run_capacity_bounded_campaign(
        &cfg,
        default_budget("b-det"),
        &PromotedLedger::default(),
        &sk,
        |_src| StepOutcome::DefectLost,
    )
    .unwrap();

    assert_eq!(run1.signed_receipt, run2.signed_receipt);
    assert_eq!(run1.final_report, run2.final_report);
    assert_eq!(run1.log_events, run2.log_events);
}

#[test]
fn kk_23_track_u_campaign_rejects_zero_max_rounds() {
    let (sk, _) = generate_keypair_from_seed(&[12; 32]);
    let cfg = CapacityBoundedCampaignConfig {
        base_campaign: CampaignConfig::default(),
        detector: SaturationDetectorConfig::try_new("def-z", 2, 6, 500, 0).unwrap(),
        max_rounds: 0,
        round_attack_classes: vec![],
        kl_cost_per_explored_candidate_microln: 1_000,
        kl_gain_per_promoted_bypass_microln: 1_000,
        detection_alpha_millionths: 50_000,
    };
    let err = run_capacity_bounded_campaign(
        &cfg,
        default_budget("b-z0"),
        &PromotedLedger::default(),
        &sk,
        |_src| StepOutcome::DefectLost,
    )
    .unwrap_err();
    assert_eq!(err, SaturationDetectorError::ZeroMaxRounds);
}

// ============================================================================
// Track KK.3 — Defender Capacity Report & Minimax / Operator Summaries
// ============================================================================

#[test]
fn kk_24_report_zero_capacity_used_initial_state() {
    let cfg = SaturationDetectorConfig::try_new("def-fresh", 3, 6, 500, 0).unwrap();
    let det = SaturationDetector::try_new(cfg, default_budget("b-fresh")).unwrap();
    let (_, vk) = generate_keypair_from_seed(&[1; 32]);
    let report = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();

    assert_eq!(
        report.schema_version,
        DEFENDER_CAPACITY_REPORT_SCHEMA_VERSION
    );
    assert_eq!(report.bead_id, KK3_BEAD_ID);
    assert_eq!(report.kl_divergence_achieved_microln, 0);
    assert_eq!(report.capacity_utilization_millionths, 0);
    assert_eq!(report.hardness_level, HardnessLevel::EarlyExploration);
    assert_eq!(report.saturation_status, SaturationStatus::Unsaturated);
    assert_eq!(
        report.minimax_validation.veeravalli_mei_min_add_samples,
        None
    );
    assert!(report.has_valid_content_hash());
}

#[test]
fn kk_25_report_hardening_in_progress_tier_at_40_percent() {
    let cfg = SaturationDetectorConfig::try_new("def-mid", 5, 6, 500, 0).unwrap();
    let mut budget = KLBudget::try_new("b-mid", 1_000_000, 50_000).unwrap();
    budget
        .allocate(AttackClass::PromptInjection, 500_000)
        .unwrap();
    let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
    det.observe_round(&obs(
        1,
        AttackClass::PromptInjection,
        200_000,
        400_000,
        "m1",
    ))
    .unwrap();

    let (_, vk) = generate_keypair_from_seed(&[2; 32]);
    let report = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
    assert_eq!(report.capacity_utilization_millionths, 400_000);
    assert_eq!(report.capacity_utilization_basis_points, 4_000);
    assert_eq!(report.hardness_level, HardnessLevel::HardeningInProgress);
    assert!(report.operator_summary.contains("40.00%"));
}

#[test]
fn kk_26_report_near_saturation_tier_at_85_percent() {
    let cfg = SaturationDetectorConfig::try_new("def-near", 5, 6, 500, 0).unwrap();
    let mut budget = KLBudget::try_new("b-near", 1_000_000, 50_000).unwrap();
    budget
        .allocate(AttackClass::CapabilityProbe, 900_000)
        .unwrap();
    let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
    det.observe_round(&obs(
        1,
        AttackClass::CapabilityProbe,
        500_000,
        850_000,
        "n1",
    ))
    .unwrap();

    let (_, vk) = generate_keypair_from_seed(&[3; 32]);
    let report = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
    assert_eq!(report.hardness_level, HardnessLevel::NearSaturation);
    assert_eq!(report.remaining_distinguishability_budget_microln, 150_000);
    assert!(report.operator_summary.contains("85.00%"));
}

#[test]
fn kk_27_report_flags_unverified_receipt_signature_conservatively() {
    let cfg = SaturationDetectorConfig::try_new("def-badkey", 1, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-bk")).unwrap();
    det.observe_round(&obs(1, AttackClass::PromptInjection, 1_000, 5_000, "bk"))
        .unwrap();
    let (sk, _) = generate_keypair_from_seed(&[4; 32]);
    let (_, wrong_vk) = generate_keypair_from_seed(&[5; 32]);
    let signed = det.emit_signed_saturation_receipt(&sk).unwrap();

    let report = build_defender_capacity_report(&det, Some(&signed), &wrong_vk, 50_000).unwrap();
    assert_eq!(report.saturation_status, SaturationStatus::Saturated);
    assert!(
        !report
            .saturation_notification
            .as_ref()
            .unwrap()
            .fleet_signature_verified
    );
    // Conservative: does NOT claim InformationTheoreticallyHardened without verified fleet signature!
    assert_eq!(report.hardness_level, HardnessLevel::NearSaturation);
}

#[test]
fn kk_28_report_surfaces_operator_override_status_and_summary() {
    let cfg = SaturationDetectorConfig::try_new("def-ov-rep", 1, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-ov-rep")).unwrap();
    det.observe_round(&obs(1, AttackClass::PromptInjection, 1_000, 5_000, "or1"))
        .unwrap();
    det.override_saturation(
        "oncall-eng",
        "recalibrating bounds",
        &hash_hex("auth"),
        15_000,
    )
    .unwrap();

    let (sk, vk) = generate_keypair_from_seed(&[6; 32]);
    let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
    let report = build_defender_capacity_report(&det, Some(&signed), &vk, 50_000).unwrap();
    assert_eq!(
        report.saturation_status,
        SaturationStatus::SaturatedOperatorOverridden
    );
    assert_eq!(report.hardness_level, HardnessLevel::OperatorOverridden);
    assert!(report.operator_summary.contains("OVERRIDDEN BY OPERATOR"));
}

#[test]
fn kk_29_report_flags_kl_exceeding_sion_minimax_ceiling() {
    let cfg = SaturationDetectorConfig::try_new("def-ceil", 2, 6, 500, 0).unwrap();
    let mut budget = KLBudget::try_new("b-ceil", 100_000, 10_000).unwrap();
    budget
        .allocate(AttackClass::PromptInjection, 100_000)
        .unwrap();
    let mut det = SaturationDetector::try_new(cfg, budget).unwrap();
    // Observed KL exceeds initial budget ceiling (anomaly / miscalibration)
    det.observe_round(&obs(
        1,
        AttackClass::PromptInjection,
        250_000,
        50_000,
        "ceil",
    ))
    .unwrap();
    let (_, vk) = generate_keypair_from_seed(&[7; 32]);
    let report = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
    assert!(!report.minimax_validation.achieved_within_minimax_ceiling);
}

#[test]
fn kk_30_report_per_attack_class_tracks_exhausted_class() {
    let cfg = SaturationDetectorConfig::try_new("def-cls", 5, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-cls")).unwrap();
    // Default PromptInjection allocation is 80_000 microln
    det.observe_round(&obs(1, AttackClass::PromptInjection, 60_000, 80_000, "cls"))
        .unwrap();
    let (_, vk) = generate_keypair_from_seed(&[8; 32]);
    let report = build_defender_capacity_report(&det, None, &vk, 50_000).unwrap();
    let pi = &report.per_attack_class[&AttackClass::PromptInjection];
    assert_eq!(pi.allocated_microln, 80_000);
    assert_eq!(pi.spent_microln, 80_000);
    assert_eq!(pi.remaining_microln, 0);
    assert_eq!(pi.utilization_millionths, 1_000_000);
    assert!(pi.class_exhausted);
    assert!(!report.per_attack_class[&AttackClass::CapabilityProbe].class_exhausted);
}

#[test]
fn kk_31_report_structured_log_event_and_serde_roundtrip() {
    let cfg = SaturationDetectorConfig::try_new("def-log-rt", 1, 6, 500, 0).unwrap();
    let mut det = SaturationDetector::try_new(cfg, default_budget("b-lrt")).unwrap();
    det.observe_round(&obs(
        1,
        AttackClass::TypedEffectLaundering,
        2_000,
        10_000,
        "rt",
    ))
    .unwrap();
    let (sk, vk) = generate_keypair_from_seed(&[9; 32]);
    let signed = det.emit_signed_saturation_receipt(&sk).unwrap();
    let report = build_defender_capacity_report(&det, Some(&signed), &vk, 50_000).unwrap();

    let log = report.structured_log_event();
    assert_eq!(log.bead_id, KK3_BEAD_ID);
    assert_eq!(log.report_content_hash, report.content_hash);
    assert!(log.minimax_valid);

    let json = serde_json::to_string_pretty(&report).unwrap();
    let decoded: frankenengine_engine::capacity::DefenderCapacityReport =
        serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, report);
    assert!(decoded.has_valid_content_hash());
}

#[test]
fn kk_32_multi_defender_comparison_ranks_hardness_deterministically() {
    let (sk, vk) = generate_keypair_from_seed(&[10; 32]);
    let mut reports = BTreeMap::new();

    for (id, kl, dep, consec) in [
        ("defender-weak", 300_000u64, 100_000u64, 3u32),
        ("defender-hardened", 500u64, 5_000u64, 1u32),
    ] {
        let cfg = SaturationDetectorConfig::try_new(id, consec, 6, 500, 0).unwrap();
        let mut det = SaturationDetector::try_new(cfg, default_budget(&format!("b-{id}"))).unwrap();
        det.observe_round(&obs(1, AttackClass::PromptInjection, kl, dep, id))
            .unwrap();
        let signed = det
            .is_saturated()
            .then(|| det.emit_signed_saturation_receipt(&sk).unwrap());
        let rep = build_defender_capacity_report(&det, signed.as_ref(), &vk, 50_000).unwrap();
        reports.insert(id, rep);
    }

    assert_eq!(
        reports["defender-weak"].hardness_level,
        HardnessLevel::EarlyExploration
    );
    assert_eq!(
        reports["defender-hardened"].hardness_level,
        HardnessLevel::InformationTheoreticallyHardened
    );
    assert!(
        reports["defender-weak"].kl_divergence_achieved_microln
            > reports["defender-hardened"].kl_divergence_achieved_microln
    );
}

#[test]
fn kk_33_report_rejects_invalid_alpha_fail_closed() {
    let cfg = SaturationDetectorConfig::try_new("def-alpha", 2, 6, 500, 0).unwrap();
    let det = SaturationDetector::try_new(cfg, default_budget("b-alpha")).unwrap();
    let (_, vk) = generate_keypair_from_seed(&[13; 32]);
    assert!(matches!(
        build_defender_capacity_report(&det, None, &vk, 0),
        Err(DefenderCapacityError::InvalidAlpha {
            alpha_millionths: 0
        })
    ));
}
