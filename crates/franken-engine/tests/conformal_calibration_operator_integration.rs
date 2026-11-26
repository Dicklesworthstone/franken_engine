#![forbid(unsafe_code)]

//! End-to-end integration tests for Track GG.3 (`bd-cixqu.33.3`) and Track GG.5
//! (`bd-cixqu.33.5`): conformal calibration drift operator surface, retraining
//! criteria, split-leakage quarantine, ledger composition, and deterministic
//! fuzz-invariant regression corpus.

use frankenengine_engine::conformal_calibration::{
    Alpha, CalibrationGateVerdict, calibrate_over_ledger,
};
use frankenengine_engine::conformal_calibration_operator::{
    CONFORMAL_DRIFT_COMPONENT, CONFORMAL_DRIFT_POLICY_ID, CONFORMAL_DRIFT_SCHEMA_VERSION,
    CalibrationDriftWarning, ConformalDriftAssessment, ConformalDriftError, ConformalDriftSnapshot,
    ConformalDriftThresholds, ConformalDriftWarningSeverity, ConformalOperatorAction,
    RetrainUrgency, SequentialObservation, TrackGgInvariantInput, WARN_APPROACHING_DRIFT_WATERMARK,
    WARN_CONSECUTIVE_VIOLATIONS, WARN_COVERAGE_BELOW_TARGET, WARN_SPLIT_LEAKAGE,
    WARN_STALE_CALIBRATION, WARN_VILLE_E_VALUE_CROSSED, WARN_WARMUP_OR_SATURATED,
    assess_conformal_drift, default_ville_threshold_millionths, min_certifiable_sample_size,
    verify_track_gg_invariants,
};
use frankenengine_engine::conformal_split_independence::SplitIndependenceVerdict;
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::martingale_decision_ledger::{MartingaleLedger, StoppingThreshold};
use frankenengine_engine::runtime_decision_theory::CalibrationStatus;
use frankenengine_engine::security_epoch::SecurityEpoch;

fn digest(seed: u8) -> ContentHash {
    ContentHash::from_bytes([seed; 32])
}

fn baseline_certified_snapshot() -> ConformalDriftSnapshot {
    ConformalDriftSnapshot {
        trace_id: "trace-gg5-int".to_string(),
        decision_id: "dec-gg5-int".to_string(),
        alpha_millionths: 50_000, // alpha=0.05 => 95% coverage, min_certifiable=19, Ville=20_000_000
        calibration_epoch: 100,
        decision_epoch: 102,
        max_staleness_epochs: 10,
        min_calibration_size: 20,
        calibration_scores_millionths: (1..=30).map(|s| s * 10_000).collect(),
        calibration_digests: (1..=30).map(digest).collect(),
        test_digests: vec![digest(250)],
        sequential_observations: (0..30)
            .map(|i| SequentialObservation {
                epoch: 100 + (i % 3),
                covered: true,
            })
            .collect(),
        thresholds: ConformalDriftThresholds::default(),
    }
}

fn warning_codes(warnings: &[CalibrationDriftWarning]) -> Vec<&str> {
    warnings.iter().map(|w| w.code.as_str()).collect()
}

#[test]
fn gg5_end_to_end_causal_ledger_split_certifies_cleanly() {
    // Build a real MartingaleLedger with 25 causal events and verify that
    // feeding past events [0..24] as held-out calibration and event [24] as the
    // test point produces a ContinueCertified verdict with exact bound linkage.
    let threshold = StoppingThreshold::try_from_log_millionths(2_995_732).unwrap();
    let mut ledger = MartingaleLedger::new(threshold, SecurityEpoch::from_raw(42));
    let scores: Vec<i64> = (1..=25).map(|i| i * 5_000).collect();
    for i in 0..25 {
        ledger
            .append(
                -5_000,
                ContentHash::compute(format!("gg5-decision-{i}").as_bytes()),
                (i as u64 + 1) * 1_000,
            )
            .expect("ledger append");
    }

    let bounds = calibrate_over_ledger(&ledger, &scores, Alpha::FIVE_PERCENT).unwrap();
    assert_eq!(bounds.len(), 25);
    let last_decision = bounds.last().unwrap();
    assert!(!last_decision.bound.saturated);

    let past_digests: Vec<ContentHash> = ledger.events()[..24]
        .iter()
        .map(|e| e.payload_digest)
        .collect();
    let test_digest = ledger.events()[24].payload_digest;

    let snap = ConformalDriftSnapshot {
        trace_id: "trace-ledger-causal".to_string(),
        decision_id: format!("seq-{}", last_decision.sequence),
        alpha_millionths: Alpha::FIVE_PERCENT.millionths(),
        calibration_epoch: 42,
        decision_epoch: 42,
        max_staleness_epochs: 5,
        min_calibration_size: 20,
        calibration_scores_millionths: scores[..24].to_vec(),
        calibration_digests: past_digests,
        test_digests: vec![test_digest],
        sequential_observations: (0..24)
            .map(|_| SequentialObservation {
                epoch: 42,
                covered: true,
            })
            .collect(),
        thresholds: ConformalDriftThresholds::default(),
    };

    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(report.schema_version, CONFORMAL_DRIFT_SCHEMA_VERSION);
    assert_eq!(report.component, CONFORMAL_DRIFT_COMPONENT);
    assert_eq!(report.policy_id, CONFORMAL_DRIFT_POLICY_ID);
    assert_eq!(report.action, ConformalOperatorAction::ContinueCertified);
    assert_eq!(report.action.exit_code(), 0);
    assert!(!report.safe_mode_required);
    assert_eq!(report.certified_bound, Some(last_decision.bound));
    assert!(report.warnings.is_empty());
    assert_eq!(report.audit_events.len(), 4);
    assert!(report.audit_events.iter().all(|e| e.error_code.is_none()));
}

#[test]
fn gg5_leaking_test_event_from_ledger_triggers_emergency_quarantine() {
    let mut snap = baseline_certified_snapshot();
    // Inject two calibration digests into the test set.
    snap.test_digests = vec![digest(5), digest(15), digest(250)];

    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(
        report.action,
        ConformalOperatorAction::QuarantineSplitLeakage
    );
    assert_eq!(report.action.exit_code(), 2);
    assert!(report.safe_mode_required);
    assert!(report.certified_bound.is_none());
    assert_eq!(
        report.retrain_decision.urgency,
        RetrainUrgency::EmergencyPurgeAndAudit
    );
    assert!(report.retrain_decision.required);
    assert!(report.retrain_decision.must_purge_existing_calibration);
    assert_eq!(report.retrain_decision.additional_samples_needed, 20);
    assert!(warning_codes(&report.warnings).contains(&WARN_SPLIT_LEAKAGE));
    match &report.independence_verdict {
        SplitIndependenceVerdict::RefusedDependentSplit {
            overlap,
            leaking_digests,
            ..
        } => {
            assert_eq!(*overlap, 2);
            assert_eq!(leaking_digests, &vec![digest(5), digest(15)]);
        }
        other => panic!("expected RefusedDependentSplit, got {other:?}"),
    }
    let summary = report.render_summary();
    assert!(summary.contains("QUARANTINE_SPLIT_LEAKAGE"));
    assert!(summary.contains(WARN_SPLIT_LEAKAGE));
}

#[test]
fn gg5_exact_staleness_boundary_is_inclusive_and_plus_one_forces_retrain() {
    let mut at_boundary = baseline_certified_snapshot();
    at_boundary.decision_epoch = 110; // lag == max_staleness_epochs == 10 (inclusive!)
    let ok = assess_conformal_drift(&at_boundary).unwrap();
    assert_eq!(ok.action, ConformalOperatorAction::ContinueCertified);
    assert_eq!(ok.retrain_decision.urgency, RetrainUrgency::Scheduled);
    assert!(warning_codes(&ok.warnings).contains(&WARN_APPROACHING_DRIFT_WATERMARK));

    let mut past_boundary = at_boundary;
    past_boundary.decision_epoch = 111; // lag == 11 > 10
    let stale = assess_conformal_drift(&past_boundary).unwrap();
    assert_eq!(stale.action, ConformalOperatorAction::RetrainCalibration);
    assert_eq!(stale.action.exit_code(), 2);
    assert!(stale.safe_mode_required);
    assert!(stale.certified_bound.is_none());
    assert!(stale.retrain_decision.required);
    assert_eq!(stale.retrain_decision.urgency, RetrainUrgency::Immediate);
    assert!(stale.retrain_decision.must_purge_existing_calibration);
    assert_eq!(stale.retrain_decision.target_calibration_epoch, 111);
    assert!(matches!(
        stale.freshness_verdict,
        CalibrationGateVerdict::RefusedStale { lag: 11, .. }
    ));
    assert!(warning_codes(&stale.warnings).contains(&WARN_STALE_CALIBRATION));
}

#[test]
fn gg5_ville_e_value_drift_stops_even_when_empirical_coverage_still_meets_target() {
    // At alpha=0.10 (90% target), step LR on miss is 0.90/0.10 = 9.0.
    // Ville threshold is ceil(1/0.10) = 10_000_000 (10.0).
    // Two misses out of 40 observations give 38/40 = 95% >= 90% (Calibrated!),
    // YET e_value = 9 * 9 = 81.0 >= 10.0 (Ville crossed!).
    let mut snap = baseline_certified_snapshot();
    snap.alpha_millionths = 100_000;
    snap.sequential_observations = (0..40)
        .map(|i| SequentialObservation {
            epoch: 102,
            covered: i != 10 && i != 25,
        })
        .collect();
    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(report.sequential_status, CalibrationStatus::Calibrated);
    assert_eq!(report.ville_threshold_millionths, 10_000_000);
    assert_eq!(report.e_value_millionths, 81_000_000);
    assert_eq!(report.action, ConformalOperatorAction::RetrainCalibration);
    assert!(report.safe_mode_required);
    assert!(report.retrain_decision.required);
    assert!(warning_codes(&report.warnings).contains(&WARN_VILLE_E_VALUE_CROSSED));
}

#[test]
fn gg5_consecutive_violation_streak_triggers_retrain_warning() {
    let mut snap = baseline_certified_snapshot();
    // Use alpha = 0.25 (75% coverage, step LR = 3.0) with high custom Ville threshold
    // so consecutive_violations = 3 triggers distinctly alongside or without Ville.
    snap.alpha_millionths = 250_000;
    snap.thresholds.max_consecutive_violations = 3;
    snap.thresholds.ville_e_value_threshold_millionths = Some(100_000_000);
    snap.sequential_observations = (0..30)
        .map(|i| SequentialObservation {
            epoch: 102,
            covered: !(27..30).contains(&i),
        })
        .collect();

    let report = assess_conformal_drift(&snap).unwrap();
    assert!(report.violation_flagged);
    assert_eq!(report.sequential_status, CalibrationStatus::Calibrated); // 27/30 = 90% >= 75%
    assert_eq!(report.action, ConformalOperatorAction::RetrainCalibration);
    assert!(warning_codes(&report.warnings).contains(&WARN_CONSECUTIVE_VIOLATIONS));
    assert!(report.retrain_decision.required);
}

#[test]
fn gg5_coverage_out_of_tolerance_triggers_retrain_with_exact_shortfall() {
    let mut snap = baseline_certified_snapshot();
    snap.alpha_millionths = 100_000; // target 900_000
    snap.thresholds.ville_e_value_threshold_millionths = Some(1_000_000_000_000);
    snap.thresholds.max_consecutive_violations = 100;
    // 17/20 = 850_000 < 900_000 (shortfall = 50_000).
    snap.sequential_observations = (0..20)
        .map(|i| SequentialObservation {
            epoch: 102,
            covered: i >= 3,
        })
        .collect();
    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(report.sequential_status, CalibrationStatus::OutOfTolerance);
    assert_eq!(report.empirical_coverage_millionths, 850_000);
    assert_eq!(report.coverage_shortfall_millionths, 50_000);
    assert_eq!(report.action, ConformalOperatorAction::RetrainCalibration);
    assert!(warning_codes(&report.warnings).contains(&WARN_COVERAGE_BELOW_TARGET));
}

#[test]
fn gg5_saturated_sample_at_policy_min_below_certifiable_min_holds_warmup() {
    // alpha=0.05 requires min_certifiable=19, but policy min_calibration_size=10
    // and calibration has n=15 => freshness gate returns RefusedUncertifiable.
    let mut snap = baseline_certified_snapshot();
    snap.min_calibration_size = 10;
    snap.calibration_scores_millionths.truncate(15);
    snap.calibration_digests.truncate(15);
    snap.sequential_observations.truncate(15);

    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(report.min_certifiable_size, 19);
    assert_eq!(report.recommended_calibration_size, 19);
    assert!(matches!(
        report.freshness_verdict,
        CalibrationGateVerdict::RefusedUncertifiable {
            calibration_size: 15,
            quantile_rank: 16
        }
    ));
    assert_eq!(report.action, ConformalOperatorAction::HoldWarmupSafeMode);
    assert!(!report.retrain_decision.required);
    assert!(!report.retrain_decision.must_purge_existing_calibration);
    assert_eq!(report.retrain_decision.additional_samples_needed, 4);
    assert!(warning_codes(&report.warnings).contains(&WARN_WARMUP_OR_SATURATED));
}

#[test]
fn gg5_e_value_advisory_watermark_warns_proactively_before_stopping() {
    // alpha = 0.10 => Ville threshold = 10_000_000, single miss LR = 9_000_000 (90% >= 50% advisory).
    let mut snap = baseline_certified_snapshot();
    snap.alpha_millionths = 100_000;
    snap.sequential_observations = (0..25)
        .map(|i| SequentialObservation {
            epoch: 102,
            covered: i != 0,
        })
        .collect();
    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(report.e_value_millionths, 9_000_000);
    assert_eq!(report.action, ConformalOperatorAction::ContinueCertified);
    assert_eq!(report.retrain_decision.urgency, RetrainUrgency::Scheduled);
    assert!(report.warnings.iter().any(|w| {
        w.code == WARN_APPROACHING_DRIFT_WATERMARK
            && w.severity == ConformalDriftWarningSeverity::Info
    }));
}

#[test]
fn gg5_clock_skew_replay_epoch_has_zero_lag_and_certifies() {
    let mut snap = baseline_certified_snapshot();
    snap.calibration_epoch = 200;
    snap.decision_epoch = 150;
    let report = assess_conformal_drift(&snap).unwrap();
    assert_eq!(report.epoch_lag, 0);
    assert_eq!(report.action, ConformalOperatorAction::ContinueCertified);
}

#[test]
fn gg5_assessment_is_bit_exact_deterministic_and_serde_roundtrips() {
    let snap = baseline_certified_snapshot();
    let a = assess_conformal_drift(&snap).unwrap();
    let b = assess_conformal_drift(&snap).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.report_hash, b.report_hash);

    let json = serde_json::to_string_pretty(&a).unwrap();
    let parsed: ConformalDriftAssessment = serde_json::from_str(&json).unwrap();
    assert_eq!(parsed, a);
}

#[test]
fn gg5_validation_rejects_invalid_advisory_percentages() {
    let mut snap = baseline_certified_snapshot();
    snap.thresholds.staleness_advisory_pct = 0;
    assert!(matches!(
        assess_conformal_drift(&snap),
        Err(ConformalDriftError::InvalidAdvisoryPercentage { .. })
    ));

    let mut snap2 = baseline_certified_snapshot();
    snap2.thresholds.e_value_advisory_pct = 101;
    assert!(matches!(
        assess_conformal_drift(&snap2),
        Err(ConformalDriftError::InvalidAdvisoryPercentage { .. })
    ));
}

#[test]
fn gg3_fuzz_invariant_oracle_passes_adversarial_boundary_corpus() {
    // Exercises the exact Track GG.3 fuzz oracle across boundary alphas,
    // extreme i64 scores, ties, empty sets, saturation cliffs, clock skew,
    // staleness cliffs, and split-leakage overlap patterns.
    let alphas = [1u32, 10_000, 50_000, 100_000, 500_000, 999_999];
    for &alpha_m in &alphas {
        let alpha = Alpha::from_millionths(alpha_m).unwrap();
        let min_n = min_certifiable_sample_size(alpha);
        assert!(default_ville_threshold_millionths(alpha) > 1_000_000);

        // Empty calibration + empty test
        verify_track_gg_invariants(&TrackGgInvariantInput {
            alpha_millionths: alpha_m,
            calibration_scores: &[],
            probe_scores: &[0, i64::MIN, i64::MAX],
            calibration_epoch: 5,
            decision_epoch: 5,
            max_staleness_epochs: 0,
            min_calibration_size: 1,
            cal_digest_seeds: &[],
            test_digest_seeds: &[],
            sequential_events: &[],
        });

        // Extreme scores with ties, disjoint digests, fresh
        verify_track_gg_invariants(&TrackGgInvariantInput {
            alpha_millionths: alpha_m,
            calibration_scores: &[i64::MIN, i64::MIN, -42, 0, 0, 0, 42, i64::MAX, i64::MAX],
            probe_scores: &[i64::MIN, -43, -42, -1, 0, 1, 42, 43, i64::MAX],
            calibration_epoch: 10,
            decision_epoch: 10,
            max_staleness_epochs: 0,
            min_calibration_size: 5,
            cal_digest_seeds: &[1, 2, 3, 4],
            test_digest_seeds: &[5, 6],
            sequential_events: &[true, true, false, true, false, false],
        });

        // Saturation boundary (for tractable min_n <= 100)
        if min_n <= 100 {
            let below: Vec<i64> = (0..(min_n - 1) as i64).collect();
            let at_min: Vec<i64> = (0..min_n as i64).collect();
            let cal_seeds: Vec<u8> = (0..(min_n.min(200) as u8)).collect();
            let all_covered = vec![true; min_n as usize];
            verify_track_gg_invariants(&TrackGgInvariantInput {
                alpha_millionths: alpha_m,
                calibration_scores: &below,
                probe_scores: &[-1, 0, min_n as i64],
                calibration_epoch: 10,
                decision_epoch: 12,
                max_staleness_epochs: 5,
                min_calibration_size: 1,
                cal_digest_seeds: &cal_seeds,
                test_digest_seeds: &[255],
                sequential_events: &all_covered,
            });
            verify_track_gg_invariants(&TrackGgInvariantInput {
                alpha_millionths: alpha_m,
                calibration_scores: &at_min,
                probe_scores: &[-1, 0, min_n as i64],
                calibration_epoch: 10,
                decision_epoch: 12,
                max_staleness_epochs: 5,
                min_calibration_size: 1,
                cal_digest_seeds: &cal_seeds,
                test_digest_seeds: &[255],
                sequential_events: &all_covered,
            });
            // Overlapping digest + stale epoch => Quarantine dominates Retrain
            verify_track_gg_invariants(&TrackGgInvariantInput {
                alpha_millionths: alpha_m,
                calibration_scores: &at_min,
                probe_scores: &[0, 1],
                calibration_epoch: 10,
                decision_epoch: 50,
                max_staleness_epochs: 5,
                min_calibration_size: 1,
                cal_digest_seeds: &[10, 20, 30],
                test_digest_seeds: &[20, 40],
                sequential_events: &[false, false, false, false, false],
            });
        }
    }
}
