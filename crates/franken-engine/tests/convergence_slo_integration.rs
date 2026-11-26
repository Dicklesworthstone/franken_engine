#![forbid(unsafe_code)]

//! Integration tests for convergence SLO measurement and artifact publication.
//!
//! These tests verify the end-to-end convergence measurement workflow including
//! quarantine decision tracking, statistical analysis, SLO violation detection,
//! and artifact publication.

use frankenengine_engine::convergence_slo::{
    ConvergenceMeter, ConvergenceSloConfig, StatisticalAnalysisConfig,
};
use frankenengine_engine::fleet_immune_protocol::NodeId;
use frankenengine_engine::quarantine_propagation::QuarantineDecision;
use frankenengine_engine::security_epoch::SecurityEpoch;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn test_config() -> ConvergenceSloConfig {
    let temp_dir = TempDir::new().unwrap();
    ConvergenceSloConfig {
        max_convergence_time_ms: 500,
        artifacts_directory: temp_dir.path().to_path_buf(),
        detailed_tracking: true,
        statistical_analysis: StatisticalAnalysisConfig {
            min_sample_size: 3,
            percentiles: vec![50.0, 95.0, 99.0],
            outlier_detection: true,
        },
    }
}

fn test_decision() -> QuarantineDecision {
    QuarantineDecision::new(
        "test-extension".to_string(),
        "Test quarantine decision".to_string(),
        NodeId("originator-instance".to_string()),
        1,
        SecurityEpoch::from_raw(1),
    )
}

#[test]
fn test_convergence_time_measured() {
    let config = test_config();
    let mut meter = ConvergenceMeter::new(config);

    let decision = test_decision();
    let evidence_hash = decision.evidence_hash;

    // Start measurement
    meter.start_measurement(&decision, 3).unwrap();

    let decision_time = Instant::now();
    let ack_time_1 = decision_time + Duration::from_millis(50);
    let ack_time_2 = decision_time + Duration::from_millis(100);

    // Record acknowledgments
    let converged_1 = meter
        .record_acknowledgment(evidence_hash, NodeId("instance-1".to_string()), ack_time_1)
        .unwrap();
    assert!(!converged_1);

    let converged_2 = meter
        .record_acknowledgment(evidence_hash, NodeId("instance-2".to_string()), ack_time_2)
        .unwrap();
    assert!(converged_2);

    // Verify measurement was completed
    assert_eq!(meter.completed_measurements.len(), 1);
    let measurement = &meter.completed_measurements[0];
    assert!(measurement.is_converged());
    assert!(measurement.convergence_duration_ms.is_some());
}

#[test]
fn test_slo_met() {
    let config = ConvergenceSloConfig {
        max_convergence_time_ms: 200, // 200ms threshold
        ..test_config()
    };
    let mut meter = ConvergenceMeter::new(config);

    let decision = test_decision();
    let evidence_hash = decision.evidence_hash;

    meter.start_measurement(&decision, 2).unwrap();

    // Fast convergence (under threshold)
    let ack_time = Instant::now() + Duration::from_millis(100);
    meter
        .record_acknowledgment(evidence_hash, NodeId("instance-1".to_string()), ack_time)
        .unwrap();

    let measurement = &meter.completed_measurements[0];
    assert_eq!(measurement.slo_met, Some(true));
}

#[test]
fn test_slo_violated() {
    let config = ConvergenceSloConfig {
        max_convergence_time_ms: 50, // Very low threshold
        ..test_config()
    };
    let mut meter = ConvergenceMeter::new(config);

    let decision = test_decision();
    let evidence_hash = decision.evidence_hash;

    meter.start_measurement(&decision, 2).unwrap();

    // Slow convergence (over threshold)
    let ack_time = Instant::now() + Duration::from_millis(100);
    meter
        .record_acknowledgment(evidence_hash, NodeId("instance-1".to_string()), ack_time)
        .unwrap();

    let measurement = &meter.completed_measurements[0];
    assert_eq!(measurement.slo_met, Some(false));
}

#[test]
fn test_statistical_analysis() {
    let config = ConvergenceSloConfig {
        statistical_analysis: StatisticalAnalysisConfig {
            min_sample_size: 3,
            percentiles: vec![50.0, 95.0, 99.0],
            outlier_detection: false,
        },
        ..test_config()
    };
    let mut meter = ConvergenceMeter::new(config);

    // Create multiple measurements with known convergence times
    let convergence_times = [100u64, 200, 300, 400, 500];

    for (i, &time_ms) in convergence_times.iter().enumerate() {
        let decision = QuarantineDecision::new(
            format!("extension-{}", i),
            "Test reason".to_string(),
            NodeId("originator".to_string()),
            i as u64 + 1,
            SecurityEpoch::from_raw(1),
        );

        meter.start_measurement(&decision, 2).unwrap();

        let ack_time = decision.decision_timestamp + Duration::from_millis(time_ms);
        meter
            .record_acknowledgment(
                decision.evidence_hash,
                NodeId("instance-1".to_string()),
                ack_time,
            )
            .unwrap();
    }

    let statistics = meter.compute_statistics().unwrap();
    assert_eq!(statistics.total_measurements, 5);
    assert_eq!(statistics.converged_count, 5);
    assert_eq!(statistics.min_convergence_ms, 100);
    assert_eq!(statistics.max_convergence_ms, 500);
    assert_eq!(statistics.average_convergence_ms, 300.0);

    // Check percentiles
    assert_eq!(statistics.percentiles.get("p50"), Some(&300));
    assert_eq!(statistics.percentiles.get("p95"), Some(&480));
    assert_eq!(statistics.percentiles.get("p99"), Some(&496));
}

#[test]
fn test_artifact_json_valid() {
    let temp_dir = TempDir::new().unwrap();
    let config = ConvergenceSloConfig {
        artifacts_directory: temp_dir.path().to_path_buf(),
        statistical_analysis: StatisticalAnalysisConfig {
            min_sample_size: 1,
            ..StatisticalAnalysisConfig::default()
        },
        ..test_config()
    };
    let mut meter = ConvergenceMeter::new(config);

    // Add a completed measurement
    let decision = test_decision();
    meter.start_measurement(&decision, 2).unwrap();
    let ack_time = Instant::now() + Duration::from_millis(150);
    meter
        .record_acknowledgment(
            decision.evidence_hash,
            NodeId("instance-1".to_string()),
            ack_time,
        )
        .unwrap();

    // Compute statistics
    meter.compute_statistics().unwrap();

    // Publish artifacts
    let publication_result = meter.publish_artifacts().unwrap();
    assert!(!publication_result.published_files.is_empty());

    // Verify files were created and contain valid JSON
    for file_path in &publication_result.published_files {
        assert!(file_path.exists());
        let content = std::fs::read_to_string(file_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&content).unwrap();
        if file_path
            .file_name()
            .is_some_and(|name| name == "convergence_measurements.json")
        {
            assert!(parsed.is_array());
        } else {
            assert!(parsed.is_object());
        }
    }
}

#[test]
fn test_slow_instance_detected() {
    let config = ConvergenceSloConfig {
        statistical_analysis: StatisticalAnalysisConfig {
            min_sample_size: 3,
            outlier_detection: true,
            ..StatisticalAnalysisConfig::default()
        },
        ..test_config()
    };
    let mut meter = ConvergenceMeter::new(config);

    // Create measurements where one instance is consistently slower
    for i in 0..5 {
        let decision = QuarantineDecision::new(
            format!("extension-{}", i),
            "Test reason".to_string(),
            NodeId("originator".to_string()),
            i as u64 + 1,
            SecurityEpoch::from_raw(1),
        );

        meter.start_measurement(&decision, 3).unwrap();

        // Instance-1 is fast (50ms), Instance-2 is slow (500ms)
        let fast_ack = decision.decision_timestamp + Duration::from_millis(50);
        let slow_ack = decision.decision_timestamp + Duration::from_millis(500);

        meter
            .record_acknowledgment(
                decision.evidence_hash,
                NodeId("instance-1".to_string()),
                fast_ack,
            )
            .unwrap();

        meter
            .record_acknowledgment(
                decision.evidence_hash,
                NodeId("instance-2".to_string()),
                slow_ack,
            )
            .unwrap();
    }

    let statistics = meter.compute_statistics().unwrap();

    // Should detect instance-2 as an outlier (slowest 10%)
    assert!(!statistics.outlier_instances.is_empty());
    assert!(
        statistics
            .outlier_instances
            .contains(&NodeId("instance-2".to_string()))
    );
}

#[test]
fn test_convergence_progress_tracking() {
    let config = test_config();
    let mut meter = ConvergenceMeter::new(config);

    let decision = test_decision();
    let evidence_hash = decision.evidence_hash;

    meter.start_measurement(&decision, 4).unwrap(); // 4 instances total

    // Check initial progress
    let (acked, expected) = meter.get_convergence_progress(&evidence_hash).unwrap();
    assert_eq!(acked, 0);
    assert_eq!(expected, 3); // 4 instances - 1 originator

    // Record first acknowledgment
    meter
        .record_acknowledgment(
            evidence_hash,
            NodeId("instance-1".to_string()),
            Instant::now(),
        )
        .unwrap();

    let (acked, expected) = meter.get_convergence_progress(&evidence_hash).unwrap();
    assert_eq!(acked, 1);
    assert_eq!(expected, 3);

    // Record second acknowledgment
    meter
        .record_acknowledgment(
            evidence_hash,
            NodeId("instance-2".to_string()),
            Instant::now(),
        )
        .unwrap();

    let (acked, expected) = meter.get_convergence_progress(&evidence_hash).unwrap();
    assert_eq!(acked, 2);
    assert_eq!(expected, 3);

    // Record final acknowledgment (should trigger convergence)
    meter
        .record_acknowledgment(
            evidence_hash,
            NodeId("instance-3".to_string()),
            Instant::now(),
        )
        .unwrap();

    // Should no longer be in active measurements
    assert!(meter.get_convergence_progress(&evidence_hash).is_none());
    assert!(meter.is_decision_converged(&evidence_hash));
}

#[test]
fn test_measurement_summary() {
    let config = test_config();
    let mut meter = ConvergenceMeter::new(config);

    // Start several measurements
    for i in 0..3 {
        let decision = QuarantineDecision::new(
            format!("extension-{}", i),
            "Test reason".to_string(),
            NodeId("originator".to_string()),
            i as u64 + 1,
            SecurityEpoch::from_raw(1),
        );
        meter.start_measurement(&decision, 2).unwrap();
    }

    // Complete one measurement
    let first_decision = QuarantineDecision::new(
        "extension-0".to_string(),
        "Test reason".to_string(),
        NodeId("originator".to_string()),
        1,
        SecurityEpoch::from_raw(1),
    );

    meter
        .record_acknowledgment(
            first_decision.evidence_hash,
            NodeId("instance-1".to_string()),
            Instant::now(),
        )
        .unwrap();

    let summary = meter.get_measurement_summary();
    assert_eq!(summary.active_measurements, 2);
    assert_eq!(summary.completed_measurements, 1);
    assert_eq!(summary.total_measurements, 3);
    assert!(!summary.latest_statistics_available);
}

#[test]
fn test_slo_compliance_summary() {
    let config = ConvergenceSloConfig {
        max_convergence_time_ms: 200,
        ..test_config()
    };
    let mut meter = ConvergenceMeter::new(config);

    // Create measurements with mixed SLO compliance
    let convergence_times = [100u64, 150, 250, 300]; // First two meet SLO, last two violate

    for (i, &time_ms) in convergence_times.iter().enumerate() {
        let decision = QuarantineDecision::new(
            format!("extension-{}", i),
            "Test reason".to_string(),
            NodeId("originator".to_string()),
            i as u64 + 1,
            SecurityEpoch::from_raw(1),
        );

        meter.start_measurement(&decision, 2).unwrap();

        let ack_time = decision.decision_timestamp + Duration::from_millis(time_ms);
        meter
            .record_acknowledgment(
                decision.evidence_hash,
                NodeId("instance-1".to_string()),
                ack_time,
            )
            .unwrap();
    }

    let slo_summary = meter.generate_slo_summary();
    assert_eq!(slo_summary.total_measurements, 4);
    assert_eq!(slo_summary.slo_violations, 2);
    assert_eq!(slo_summary.slo_compliance_percentage, 50.0);
    assert_eq!(slo_summary.max_convergence_time_ms, 200);
}

#[test]
fn test_end_to_end_workflow() {
    let temp_dir = TempDir::new().unwrap();
    let config = ConvergenceSloConfig {
        max_convergence_time_ms: 300,
        artifacts_directory: temp_dir.path().to_path_buf(),
        detailed_tracking: true,
        statistical_analysis: StatisticalAnalysisConfig {
            min_sample_size: 2,
            percentiles: vec![50.0, 95.0, 99.0],
            outlier_detection: true,
        },
    };
    let mut meter = ConvergenceMeter::new(config);

    // Simulate complete workflow: decision → acknowledgments → convergence → analysis → artifacts
    let decision1 = QuarantineDecision::new(
        "malicious-extension-1".to_string(),
        "Detected malware behavior".to_string(),
        NodeId("security-scanner".to_string()),
        1,
        SecurityEpoch::from_raw(1),
    );

    let decision2 = QuarantineDecision::new(
        "malicious-extension-2".to_string(),
        "Suspicious network activity".to_string(),
        NodeId("network-monitor".to_string()),
        2,
        SecurityEpoch::from_raw(1),
    );

    // Start measurements
    meter.start_measurement(&decision1, 3).unwrap();
    meter.start_measurement(&decision2, 3).unwrap();

    // Simulate acknowledgments with different timing
    let base_time = Instant::now();

    // Decision 1: Fast convergence (under SLO)
    meter
        .record_acknowledgment(
            decision1.evidence_hash,
            NodeId("instance-1".to_string()),
            base_time + Duration::from_millis(100),
        )
        .unwrap();
    meter
        .record_acknowledgment(
            decision1.evidence_hash,
            NodeId("instance-2".to_string()),
            base_time + Duration::from_millis(150),
        )
        .unwrap();

    // Decision 2: Slow convergence (violates SLO)
    meter
        .record_acknowledgment(
            decision2.evidence_hash,
            NodeId("instance-1".to_string()),
            base_time + Duration::from_millis(250),
        )
        .unwrap();
    meter
        .record_acknowledgment(
            decision2.evidence_hash,
            NodeId("instance-2".to_string()),
            base_time + Duration::from_millis(400),
        )
        .unwrap();

    // Compute statistics
    let statistics = meter.compute_statistics().unwrap();
    assert_eq!(statistics.total_measurements, 2);
    assert_eq!(statistics.converged_count, 2);
    assert_eq!(statistics.slo_violations, 1); // Decision 2 violated SLO

    // Publish artifacts
    let publication_result = meter.publish_artifacts().unwrap();
    assert_eq!(publication_result.published_files.len(), 3); // measurements, statistics, slo_summary

    // Verify artifact content
    let artifacts_dir = publication_result.artifacts_directory;
    let measurements_file = artifacts_dir.join("convergence_measurements.json");
    let statistics_file = artifacts_dir.join("convergence_statistics.json");
    let slo_summary_file = artifacts_dir.join("slo_summary.json");

    assert!(measurements_file.exists());
    assert!(statistics_file.exists());
    assert!(slo_summary_file.exists());

    // Verify JSON structure
    let measurements_content = std::fs::read_to_string(measurements_file).unwrap();
    let measurements: Vec<serde_json::Value> = serde_json::from_str(&measurements_content).unwrap();
    assert_eq!(measurements.len(), 2);

    let statistics_content = std::fs::read_to_string(statistics_file).unwrap();
    let stats: serde_json::Value = serde_json::from_str(&statistics_content).unwrap();
    assert_eq!(stats["total_measurements"], 2);
    assert_eq!(stats["slo_violations"], 1);

    let slo_summary_content = std::fs::read_to_string(slo_summary_file).unwrap();
    let summary: serde_json::Value = serde_json::from_str(&slo_summary_content).unwrap();
    assert_eq!(summary["slo_compliance_percentage"], 50.0);
}

#[test]
fn oo3_proof_derived_slo_matches_lean4_oo2_bounds_and_implies_b2_slos() {
    use frankenengine_engine::convergence_slo::{
        ConvergenceError, OO2_CONVERGENCE_THEOREM, OO2_PROOF_MODULE, Oo2TopologyParameters,
        oo2_guaranteed_rounds, oo2_max_byzantine_faults,
    };

    // Exact parity with Lean 4 concrete_bounds_n10 / n100 / n1000
    assert_eq!(oo2_max_byzantine_faults(10), 3);
    assert_eq!(oo2_max_byzantine_faults(100), 33);
    assert_eq!(oo2_max_byzantine_faults(1000), 333);
    assert_eq!(oo2_guaranteed_rounds(1), 2);
    assert_eq!(oo2_guaranteed_rounds(7), 8);
    assert_eq!(oo2_guaranteed_rounds(10), 11);
    assert_eq!(oo2_guaranteed_rounds(18), 19);

    // B.2 normal SLO (docs/fleet_convergence_slo_v1.json): N=100, 5.0s (5000ms)
    let normal_n100 = Oo2TopologyParameters {
        profile_name: "normal-hypercube-n100".to_string(),
        fleet_size: 100,
        byzantine_faults: 33,
        honest_subgraph_diameter: 7,
        per_round_message_delay_ms: 250,
        processing_variance_ms: 100,
        clock_skew_ms: 200,
        partition_recovery_budget_ms: 0,
    };
    let normal_slo = normal_n100
        .derive_slo()
        .expect("valid OO.2 normal topology");
    assert_eq!(normal_slo.proof_module, OO2_PROOF_MODULE);
    assert_eq!(normal_slo.theorem_id, OO2_CONVERGENCE_THEOREM);
    assert_eq!(normal_slo.min_honest_nodes, 67);
    assert_eq!(normal_slo.guaranteed_rounds, 8);
    assert_eq!(normal_slo.derived_max_convergence_ms, 3_000);
    assert!(normal_slo.implies_operational_slo(5_000));

    // B.2 degraded SLO: N=100, 15.0s (15000ms)
    let degraded_n100 = Oo2TopologyParameters {
        profile_name: "degraded-mesh-n100".to_string(),
        fleet_size: 100,
        byzantine_faults: 33,
        honest_subgraph_diameter: 18,
        per_round_message_delay_ms: 500,
        processing_variance_ms: 150,
        clock_skew_ms: 500,
        partition_recovery_budget_ms: 0,
    };
    let degraded_slo = degraded_n100
        .derive_slo()
        .expect("valid OO.2 degraded topology");
    assert_eq!(degraded_slo.guaranteed_rounds, 19);
    assert_eq!(degraded_slo.derived_max_convergence_ms, 12_850);
    assert!(degraded_slo.implies_operational_slo(15_000));

    // B.2 healing SLO: N=100, 30.0s (30000ms)
    let healing_n100 = Oo2TopologyParameters {
        profile_name: "healing-mesh-n100".to_string(),
        fleet_size: 100,
        byzantine_faults: 33,
        honest_subgraph_diameter: 18,
        per_round_message_delay_ms: 500,
        processing_variance_ms: 150,
        clock_skew_ms: 500,
        partition_recovery_budget_ms: 10_000,
    };
    let healing_slo = healing_n100
        .derive_slo()
        .expect("valid OO.2 healing topology");
    assert_eq!(healing_slo.derived_max_convergence_ms, 22_850);
    assert!(healing_slo.implies_operational_slo(30_000));

    // Fail-closed rejections: 3 * f >= N, D >= N - f, N = 0, zero round delay
    let byz_violation = Oo2TopologyParameters {
        byzantine_faults: 34,
        ..normal_n100.clone()
    };
    assert!(matches!(
        byz_violation.derive_slo(),
        Err(ConvergenceError::InvalidOo2Topology { .. })
    ));
    let impossible_diameter = Oo2TopologyParameters {
        honest_subgraph_diameter: 67, // H = 100 - 33 = 67 => max connected diameter is 66
        ..normal_n100.clone()
    };
    assert!(matches!(
        impossible_diameter.derive_slo(),
        Err(ConvergenceError::InvalidOo2Topology { .. })
    ));
    let zero_fleet = Oo2TopologyParameters {
        fleet_size: 0,
        byzantine_faults: 0,
        ..normal_n100.clone()
    };
    assert!(matches!(
        zero_fleet.derive_slo(),
        Err(ConvergenceError::InvalidOo2Topology { .. })
    ));
    let zero_delay = Oo2TopologyParameters {
        per_round_message_delay_ms: 0,
        ..normal_n100.clone()
    };
    assert!(matches!(
        zero_delay.derive_slo(),
        Err(ConvergenceError::InvalidOo2Topology { .. })
    ));

    // Distinct (delay, variance) with identical sum must yield distinct derivation_hash
    let alt_split = Oo2TopologyParameters {
        per_round_message_delay_ms: 200,
        processing_variance_ms: 150,
        ..normal_n100
    };
    let alt_slo = alt_split.derive_slo().expect("valid split");
    assert_eq!(
        alt_slo.derived_max_convergence_ms,
        normal_slo.derived_max_convergence_ms
    );
    assert_ne!(alt_slo.derivation_hash, normal_slo.derivation_hash);
}

#[test]
fn oo3_empirical_validation_accepts_within_bound_and_flags_exceedance() {
    use frankenengine_engine::convergence_slo::{
        ConvergenceMeasurement, OO3_VALIDATION_SCHEMA_VERSION, Oo2TopologyParameters,
    };

    let params = Oo2TopologyParameters {
        profile_name: "normal-clique-n10".to_string(),
        fleet_size: 10,
        byzantine_faults: 3,
        honest_subgraph_diameter: 1,
        per_round_message_delay_ms: 80,
        processing_variance_ms: 20,
        clock_skew_ms: 50,
        partition_recovery_budget_ms: 0,
    };
    let temp_dir = TempDir::new().unwrap();
    let (mut config, derived) =
        ConvergenceSloConfig::from_oo2_proof(&params, temp_dir.path().to_path_buf())
            .expect("from_oo2_proof succeeds");
    // (1 + 1) * (80 + 20) + 50 = 250ms
    assert_eq!(derived.derived_max_convergence_ms, 250);
    assert_eq!(config.max_convergence_time_ms, 250);
    config.statistical_analysis.min_sample_size = 5;

    let mut meter = ConvergenceMeter::new(config.clone());
    for dur_ms in [120u64, 130, 140, 150, 160] {
        let mut m = ConvergenceMeasurement::new(&test_decision(), 10);
        m.convergence_time = Some(Instant::now());
        m.convergence_duration_ms = Some(dur_ms);
        m.evaluate_slo(config.max_convergence_time_ms);
        meter.completed_measurements.push(m);
    }

    let ok_val = meter
        .validate_against_oo2_bound(&derived)
        .expect("empirical validation succeeds");
    assert_eq!(ok_val.schema_version, OO3_VALIDATION_SCHEMA_VERSION);
    assert!(ok_val.within_proof_bound);
    assert_eq!(ok_val.total_measurements, 5);
    assert_eq!(ok_val.sample_count, 5);
    assert_eq!(ok_val.unconverged_count, 0);
    assert_eq!(ok_val.observed_max_ms, 160);
    assert!(ok_val.mean_ci95_upper_ms >= 140 && ok_val.mean_ci95_upper_ms <= 250);
    assert_eq!(ok_val.safety_margin_ms, 90);
    assert_eq!(ok_val.slo_violations, 0);
    assert_eq!(ok_val.proof_bound_violations, 0);
    let json = serde_json::to_string(&ok_val).expect("JSONL serialize");
    assert!(json.contains("oo2_convergence_in_D_plus_one_rounds"));

    // Inject an unconverged measurement: must fail closed even though all converged samples <= 250ms
    let mut meter_unconverged = ConvergenceMeter::new(config.clone());
    meter_unconverged.completed_measurements = meter.completed_measurements.clone();
    let timed_out = ConvergenceMeasurement::new(&test_decision(), 10);
    meter_unconverged.completed_measurements.push(timed_out);
    let unconverged_val = meter_unconverged
        .validate_against_oo2_bound(&derived)
        .expect("empirical validation records unconverged measurement");
    assert!(!unconverged_val.within_proof_bound);
    assert_eq!(unconverged_val.unconverged_count, 1);
    assert_eq!(unconverged_val.proof_bound_violations, 1);

    // Inject an out-of-envelope observation (310ms > 250ms) and verify fail-closed flag
    let mut outlier = ConvergenceMeasurement::new(&test_decision(), 10);
    outlier.convergence_time = Some(Instant::now());
    outlier.convergence_duration_ms = Some(310);
    outlier.evaluate_slo(config.max_convergence_time_ms);
    meter.completed_measurements.push(outlier);

    let bad_val = meter
        .validate_against_oo2_bound(&derived)
        .expect("empirical validation records exceedance");
    assert!(!bad_val.within_proof_bound);
    assert_eq!(bad_val.observed_max_ms, 310);
    assert_eq!(bad_val.safety_margin_ms, -60);
    assert_eq!(bad_val.slo_violations, 1);
    assert_eq!(bad_val.proof_bound_violations, 1);
}
