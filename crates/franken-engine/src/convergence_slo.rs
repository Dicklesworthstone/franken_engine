//! Convergence SLO measurement and artifact publication for fleet quarantine propagation.
//!
//! Tracks time from quarantine decision to all-instances-enforced, computes statistical
//! analysis (p50/p95/p99), detects SLO violations, and publishes JSON artifacts.
//!
//! Plan reference: bd-6a61n.5.3

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
#[cfg(test)]
use std::time::Duration;
use std::time::{Instant, SystemTime};

use serde::{Deserialize, Serialize};

use crate::fleet_immune_protocol::NodeId;
use crate::hash_tiers::ContentHash;
use crate::quarantine_propagation::QuarantineDecision;

// ---------------------------------------------------------------------------
// Core types
// ---------------------------------------------------------------------------

/// Configuration for convergence SLO measurement.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceSloConfig {
    /// Maximum convergence time before SLO violation (default 500ms simulated).
    pub max_convergence_time_ms: u64,
    /// Artifact output directory.
    pub artifacts_directory: PathBuf,
    /// Whether to enable detailed per-instance tracking.
    pub detailed_tracking: bool,
    /// Statistical analysis configuration.
    pub statistical_analysis: StatisticalAnalysisConfig,
}

impl Default for ConvergenceSloConfig {
    fn default() -> Self {
        Self {
            max_convergence_time_ms: 500,
            artifacts_directory: PathBuf::from("artifacts/fleet_evidence"),
            detailed_tracking: true,
            statistical_analysis: StatisticalAnalysisConfig::default(),
        }
    }
}

/// Configuration for statistical analysis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StatisticalAnalysisConfig {
    /// Number of events to collect for statistical analysis.
    pub min_sample_size: usize,
    /// Percentiles to compute.
    pub percentiles: Vec<f64>,
    /// Whether to detect outlier instances.
    pub outlier_detection: bool,
}

impl Default for StatisticalAnalysisConfig {
    fn default() -> Self {
        Self {
            min_sample_size: 10,
            percentiles: vec![50.0, 95.0, 99.0],
            outlier_detection: true,
        }
    }
}

/// Single convergence measurement for a quarantine event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceMeasurement {
    /// Evidence hash of the quarantine decision.
    pub decision_evidence_hash: ContentHash,
    /// Extension ID being quarantined.
    pub extension_id: String,
    /// Originating instance.
    pub originator_instance: NodeId,
    /// Decision start time. Not serialized — `Instant` is monotonic and
    /// meaningless across process boundaries.
    #[serde(skip, default = "Instant::now")]
    pub decision_start_time: Instant,
    /// Time when all instances acknowledged (convergence). Not serialized —
    /// monotonic.
    #[serde(skip)]
    pub convergence_time: Option<Instant>,
    /// Convergence duration in milliseconds.
    pub convergence_duration_ms: Option<u64>,
    /// Whether this event met the SLO.
    pub slo_met: Option<bool>,
    /// Per-instance acknowledgment times. Not serialized — monotonic.
    #[serde(skip)]
    pub instance_ack_times: BTreeMap<NodeId, Instant>,
    /// Number of participating instances.
    pub total_instances: usize,
    /// Measurement timestamp.
    pub measurement_timestamp: SystemTime,
}

impl ConvergenceMeasurement {
    /// Create a new convergence measurement from a quarantine decision.
    pub fn new(decision: &QuarantineDecision, total_instances: usize) -> Self {
        Self {
            decision_evidence_hash: decision.evidence_hash,
            extension_id: decision.extension_id.clone(),
            originator_instance: decision.originator_instance.clone(),
            decision_start_time: decision.decision_timestamp,
            convergence_time: None,
            convergence_duration_ms: None,
            slo_met: None,
            instance_ack_times: BTreeMap::new(),
            total_instances,
            measurement_timestamp: SystemTime::now(),
        }
    }

    /// Record acknowledgment from an instance.
    pub fn record_acknowledgment(&mut self, instance_id: NodeId, ack_time: Instant) {
        self.instance_ack_times.insert(instance_id, ack_time);

        // Check if converged (all instances except originator acknowledged)
        if self.instance_ack_times.len() >= self.total_instances.saturating_sub(1) {
            self.mark_converged();
        }
    }

    /// Mark the measurement as converged and compute duration.
    fn mark_converged(&mut self) {
        if let Some(latest_ack) = self.instance_ack_times.values().max() {
            self.convergence_time = Some(*latest_ack);
            self.convergence_duration_ms = Some(
                latest_ack
                    .duration_since(self.decision_start_time)
                    .as_millis() as u64,
            );
        }
    }

    /// Set SLO status based on convergence time and threshold.
    pub fn evaluate_slo(&mut self, max_convergence_time_ms: u64) {
        if let Some(duration_ms) = self.convergence_duration_ms {
            self.slo_met = Some(duration_ms <= max_convergence_time_ms);
        }
    }

    /// Check if this measurement has converged.
    pub fn is_converged(&self) -> bool {
        self.convergence_time.is_some()
    }

    /// Get convergence progress (acknowledged_count, total_expected).
    pub fn convergence_progress(&self) -> (usize, usize) {
        (
            self.instance_ack_times.len(),
            self.total_instances.saturating_sub(1),
        )
    }
}

/// Statistical analysis results for convergence measurements.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceStatistics {
    /// Total number of measurements analyzed.
    pub total_measurements: usize,
    /// Number of measurements that converged.
    pub converged_count: usize,
    /// Number of SLO violations.
    pub slo_violations: usize,
    /// Percentile analysis of convergence times.
    pub percentiles: BTreeMap<String, u64>,
    /// Average convergence time in milliseconds.
    pub average_convergence_ms: f64,
    /// Minimum convergence time.
    pub min_convergence_ms: u64,
    /// Maximum convergence time.
    pub max_convergence_ms: u64,
    /// Outlier instances (if outlier detection enabled).
    pub outlier_instances: Vec<NodeId>,
    /// Analysis timestamp.
    pub analysis_timestamp: SystemTime,
}

/// Convergence SLO measurement engine.
#[derive(Debug)]
pub struct ConvergenceMeter {
    /// Configuration.
    pub config: ConvergenceSloConfig,
    /// Active measurements indexed by evidence hash.
    pub active_measurements: BTreeMap<ContentHash, ConvergenceMeasurement>,
    /// Completed measurements for statistical analysis.
    pub completed_measurements: Vec<ConvergenceMeasurement>,
    /// Latest statistical analysis.
    pub latest_statistics: Option<ConvergenceStatistics>,
    /// Measurement start time.
    pub measurement_start_time: SystemTime,
}

impl ConvergenceMeter {
    /// Create a new convergence meter.
    pub fn new(config: ConvergenceSloConfig) -> Self {
        Self {
            config,
            active_measurements: BTreeMap::new(),
            completed_measurements: Vec::new(),
            latest_statistics: None,
            measurement_start_time: SystemTime::now(),
        }
    }

    /// Start measuring convergence for a quarantine decision.
    pub fn start_measurement(
        &mut self,
        decision: &QuarantineDecision,
        total_instances: usize,
    ) -> Result<(), ConvergenceError> {
        let measurement = ConvergenceMeasurement::new(decision, total_instances);
        self.active_measurements
            .insert(decision.evidence_hash, measurement);
        Ok(())
    }

    /// Record acknowledgment for a quarantine decision.
    pub fn record_acknowledgment(
        &mut self,
        evidence_hash: ContentHash,
        instance_id: NodeId,
        ack_time: Instant,
    ) -> Result<bool, ConvergenceError> {
        let measurement = self
            .active_measurements
            .get_mut(&evidence_hash)
            .ok_or(ConvergenceError::MeasurementNotFound { evidence_hash })?;

        measurement.record_acknowledgment(instance_id, ack_time);

        // If converged, evaluate SLO and move to completed
        if measurement.is_converged() {
            let mut completed_measurement = measurement.clone();
            completed_measurement.evaluate_slo(self.config.max_convergence_time_ms);

            self.completed_measurements.push(completed_measurement);
            self.active_measurements.remove(&evidence_hash);

            return Ok(true); // Converged
        }

        Ok(false) // Not yet converged
    }

    /// Get convergence progress for a specific decision.
    pub fn get_convergence_progress(&self, evidence_hash: &ContentHash) -> Option<(usize, usize)> {
        self.active_measurements
            .get(evidence_hash)
            .map(|m| m.convergence_progress())
    }

    /// Check if a decision has converged.
    pub fn is_decision_converged(&self, evidence_hash: &ContentHash) -> bool {
        if let Some(measurement) = self.active_measurements.get(evidence_hash) {
            measurement.is_converged()
        } else {
            // Check completed measurements
            self.completed_measurements
                .iter()
                .any(|m| m.decision_evidence_hash == *evidence_hash && m.is_converged())
        }
    }

    /// Compute statistical analysis over completed measurements.
    pub fn compute_statistics(&mut self) -> Result<ConvergenceStatistics, ConvergenceError> {
        if self.completed_measurements.len() < self.config.statistical_analysis.min_sample_size {
            return Err(ConvergenceError::InsufficientSampleSize {
                required: self.config.statistical_analysis.min_sample_size,
                actual: self.completed_measurements.len(),
            });
        }

        let converged_measurements: Vec<_> = self
            .completed_measurements
            .iter()
            .filter(|m| m.is_converged())
            .collect();

        if converged_measurements.is_empty() {
            return Err(ConvergenceError::NoConvergedMeasurements);
        }

        let mut convergence_times: Vec<u64> = converged_measurements
            .iter()
            .filter_map(|m| m.convergence_duration_ms)
            .collect();

        convergence_times.sort_unstable();

        // Compute percentiles
        let mut percentiles = BTreeMap::new();
        for &p in &self.config.statistical_analysis.percentiles {
            let percentile_value = compute_percentile(&convergence_times, p);
            percentiles.insert(format!("p{}", p as u32), percentile_value);
        }

        // Compute basic statistics
        let total_measurements = self.completed_measurements.len();
        let converged_count = converged_measurements.len();
        let slo_violations = converged_measurements
            .iter()
            .filter(|m| m.slo_met == Some(false))
            .count();

        let sum: u64 = convergence_times.iter().sum();
        let average_convergence_ms = sum as f64 / convergence_times.len() as f64;

        let min_convergence_ms = convergence_times.first().copied().unwrap_or(0);
        let max_convergence_ms = convergence_times.last().copied().unwrap_or(0);

        // Outlier detection (simplified: instances in slowest 10% of measurements)
        let mut outlier_instances = Vec::new();
        if self.config.statistical_analysis.outlier_detection {
            outlier_instances = self.detect_outlier_instances(&converged_measurements);
        }

        let statistics = ConvergenceStatistics {
            total_measurements,
            converged_count,
            slo_violations,
            percentiles,
            average_convergence_ms,
            min_convergence_ms,
            max_convergence_ms,
            outlier_instances,
            analysis_timestamp: SystemTime::now(),
        };

        self.latest_statistics = Some(statistics.clone());
        Ok(statistics)
    }

    /// Detect outlier instances (simplified implementation).
    fn detect_outlier_instances(&self, measurements: &[&ConvergenceMeasurement]) -> Vec<NodeId> {
        let mut instance_avg_times: BTreeMap<NodeId, Vec<u64>> = BTreeMap::new();

        // Collect acknowledgment times per instance
        for measurement in measurements {
            for (instance_id, ack_time) in &measurement.instance_ack_times {
                let duration_ms = ack_time
                    .duration_since(measurement.decision_start_time)
                    .as_millis() as u64;

                instance_avg_times
                    .entry(instance_id.clone())
                    .or_default()
                    .push(duration_ms);
            }
        }

        // Find instances in the slowest 10%
        let mut instance_averages: Vec<(NodeId, f64)> = instance_avg_times
            .into_iter()
            .map(|(id, times)| {
                let avg = times.iter().sum::<u64>() as f64 / times.len() as f64;
                (id, avg)
            })
            .collect();

        instance_averages
            .sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));

        let outlier_count = (instance_averages.len() as f64 * 0.1).ceil() as usize;
        instance_averages
            .into_iter()
            .take(outlier_count)
            .map(|(id, _)| id)
            .collect()
    }

    /// Publish convergence artifacts to the configured directory.
    pub fn publish_artifacts(&self) -> Result<ArtifactPublicationResult, ConvergenceError> {
        // Create artifacts directory
        fs::create_dir_all(&self.config.artifacts_directory).map_err(|e| {
            ConvergenceError::ArtifactPublicationFailed {
                reason: format!("Failed to create directory: {}", e),
            }
        })?;

        let timestamp = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let convergence_dir = self
            .config
            .artifacts_directory
            .join(format!("convergence_{}", timestamp));
        fs::create_dir_all(&convergence_dir).map_err(|e| {
            ConvergenceError::ArtifactPublicationFailed {
                reason: format!("Failed to create convergence directory: {}", e),
            }
        })?;

        let mut published_files = Vec::new();

        // Publish convergence measurements
        let measurements_file = convergence_dir.join("convergence_measurements.json");
        let measurements_json = serde_json::to_string_pretty(&self.completed_measurements)
            .map_err(|e| ConvergenceError::ArtifactPublicationFailed {
                reason: format!("Failed to serialize measurements: {}", e),
            })?;

        fs::write(&measurements_file, measurements_json).map_err(|e| {
            ConvergenceError::ArtifactPublicationFailed {
                reason: format!("Failed to write measurements file: {}", e),
            }
        })?;
        published_files.push(measurements_file);

        // Publish statistics if available
        if let Some(ref statistics) = self.latest_statistics {
            let statistics_file = convergence_dir.join("convergence_statistics.json");
            let statistics_json = serde_json::to_string_pretty(statistics).map_err(|e| {
                ConvergenceError::ArtifactPublicationFailed {
                    reason: format!("Failed to serialize statistics: {}", e),
                }
            })?;

            fs::write(&statistics_file, statistics_json).map_err(|e| {
                ConvergenceError::ArtifactPublicationFailed {
                    reason: format!("Failed to write statistics file: {}", e),
                }
            })?;
            published_files.push(statistics_file);
        }

        // Publish SLO summary
        let slo_summary_file = convergence_dir.join("slo_summary.json");
        let slo_summary = self.generate_slo_summary();
        let slo_summary_json = serde_json::to_string_pretty(&slo_summary).map_err(|e| {
            ConvergenceError::ArtifactPublicationFailed {
                reason: format!("Failed to serialize SLO summary: {}", e),
            }
        })?;

        fs::write(&slo_summary_file, slo_summary_json).map_err(|e| {
            ConvergenceError::ArtifactPublicationFailed {
                reason: format!("Failed to write SLO summary file: {}", e),
            }
        })?;
        published_files.push(slo_summary_file);

        Ok(ArtifactPublicationResult {
            artifacts_directory: convergence_dir,
            published_files,
            publication_timestamp: SystemTime::now(),
        })
    }

    /// Generate SLO compliance summary.
    pub fn generate_slo_summary(&self) -> SloSummary {
        let total_measurements = self.completed_measurements.len();
        let slo_violations = self
            .completed_measurements
            .iter()
            .filter(|m| m.slo_met == Some(false))
            .count();

        let slo_compliance_percentage = if total_measurements > 0 {
            ((total_measurements - slo_violations) as f64 / total_measurements as f64) * 100.0
        } else {
            0.0
        };

        SloSummary {
            max_convergence_time_ms: self.config.max_convergence_time_ms,
            total_measurements,
            slo_violations,
            slo_compliance_percentage,
            measurement_period_start: self.measurement_start_time,
            measurement_period_end: SystemTime::now(),
        }
    }

    /// Get current measurement statistics.
    pub fn get_measurement_summary(&self) -> MeasurementSummary {
        MeasurementSummary {
            active_measurements: self.active_measurements.len(),
            completed_measurements: self.completed_measurements.len(),
            total_measurements: self.active_measurements.len() + self.completed_measurements.len(),
            latest_statistics_available: self.latest_statistics.is_some(),
        }
    }
}

// ---------------------------------------------------------------------------
// Helper types and functions
// ---------------------------------------------------------------------------

/// Artifact publication result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactPublicationResult {
    /// Directory where artifacts were published.
    pub artifacts_directory: PathBuf,
    /// List of published files.
    pub published_files: Vec<PathBuf>,
    /// Publication timestamp.
    pub publication_timestamp: SystemTime,
}

/// SLO compliance summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SloSummary {
    /// Maximum convergence time threshold.
    pub max_convergence_time_ms: u64,
    /// Total measurements in the period.
    pub total_measurements: usize,
    /// Number of SLO violations.
    pub slo_violations: usize,
    /// SLO compliance percentage.
    pub slo_compliance_percentage: f64,
    /// Measurement period start.
    pub measurement_period_start: SystemTime,
    /// Measurement period end.
    pub measurement_period_end: SystemTime,
}

/// Current measurement summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MeasurementSummary {
    /// Number of active (in-progress) measurements.
    pub active_measurements: usize,
    /// Number of completed measurements.
    pub completed_measurements: usize,
    /// Total measurements (active + completed).
    pub total_measurements: usize,
    /// Whether statistical analysis is available.
    pub latest_statistics_available: bool,
}

/// Errors that can occur during convergence measurement.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ConvergenceError {
    #[error("Measurement not found for evidence hash: {evidence_hash:?}")]
    MeasurementNotFound { evidence_hash: ContentHash },
    #[error("Insufficient sample size: required {required}, actual {actual}")]
    InsufficientSampleSize { required: usize, actual: usize },
    #[error("No converged measurements available for analysis")]
    NoConvergedMeasurements,
    #[error("Artifact publication failed: {reason}")]
    ArtifactPublicationFailed { reason: String },
    #[error("Partition profile not found: {profile_name}")]
    PartitionProfileNotFound { profile_name: String },
    #[error("Convergence impossible due to partition profile: {profile_name} - {reason}")]
    ConvergenceImpossible {
        profile_name: String,
        reason: String,
    },
    #[error("Failed to load partition profiles: {reason}")]
    PartitionProfileLoadError { reason: String },
    #[error("Invalid OO.2 topology parameters for proof-derived SLO: {reason}")]
    InvalidOo2Topology { reason: String },
}

// ---------------------------------------------------------------------------
// OO.3: Proof-Derived Convergence SLO (Consequence of Lean 4 OO.2 Theorem)
// ---------------------------------------------------------------------------

/// Lean 4 module containing the mechanized OO.2 O(D)-round convergence proof.
pub const OO2_PROOF_MODULE: &str = "proofs/lean4/FleetConvergenceTheorem.lean";

/// Fully qualified Lean 4 theorem establishing convergence in `D + 1` rounds.
pub const OO2_CONVERGENCE_THEOREM: &str =
    "FrankenEngine.FleetConvergence.oo2_convergence_in_D_plus_one_rounds";

/// Schema version for structured OO.3 proof-derived SLO validation records.
pub const OO3_VALIDATION_SCHEMA_VERSION: &str = "franken-engine.oo3-convergence-slo-validation.v1";

/// Maximum Byzantine fault count satisfying OO.2's `3 * f < N` precondition
/// (matches `FrankenEngine.FleetConvergence.maxByzantineFaults`).
#[must_use]
pub const fn oo2_max_byzantine_faults(fleet_size: usize) -> usize {
    fleet_size.saturating_sub(1) / 3
}

/// Guaranteed worst-case synchronous convergence rounds `D + 1` from OO.2
/// (matches `FrankenEngine.FleetConvergence.convergenceRoundBound`).
#[must_use]
pub const fn oo2_guaranteed_rounds(honest_subgraph_diameter: usize) -> usize {
    honest_subgraph_diameter.saturating_add(1)
}

/// Physical and topological parameters translating OO.2's abstract `D + 1`
/// synchronous round bound into a wall-clock convergence SLO envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oo2TopologyParameters {
    /// Human-readable topology / profile label (e.g., `"normal-hypercube-n100"`).
    pub profile_name: String,
    /// Total fleet node count `N` (must satisfy `N >= 1`).
    pub fleet_size: usize,
    /// Assumed Byzantine fault budget `f` (must satisfy `3 * f < N`).
    pub byzantine_faults: usize,
    /// Diameter `D` of the connected honest subgraph.
    pub honest_subgraph_diameter: usize,
    /// Upper bound on single-hop synchronous message propagation delay (ms).
    pub per_round_message_delay_ms: u64,
    /// Upper bound on per-round local verification and decision processing variance (ms).
    pub processing_variance_ms: u64,
    /// Upper bound on inter-node clock skew across the fleet (ms).
    pub clock_skew_ms: u64,
    /// Additional bounded recovery budget for partition healing / detection (ms; `0` in normal mode).
    pub partition_recovery_budget_ms: u64,
}

/// Deterministic wall-clock convergence SLO derived from OO.2's mechanized
/// Lean 4 `O(D)` round bound (`T_rounds = D + 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oo2DerivedSlo {
    /// Profile name from the originating [`Oo2TopologyParameters`].
    pub profile_name: String,
    /// Lean 4 proof module path.
    pub proof_module: String,
    /// Lean 4 keystone theorem identifier.
    pub theorem_id: String,
    /// Total fleet size `N`.
    pub fleet_size: usize,
    /// Byzantine fault budget `f` verified to satisfy `3 * f < N`.
    pub byzantine_faults: usize,
    /// Minimum honest node count `N - f`.
    pub min_honest_nodes: usize,
    /// Honest-subgraph diameter `D`.
    pub honest_subgraph_diameter: usize,
    /// Mechanized OO.2 synchronous round upper bound `D + 1`.
    pub guaranteed_rounds: usize,
    /// Per-round budget `per_round_message_delay_ms + processing_variance_ms`.
    pub per_round_budget_ms: u64,
    /// Clock skew allowance (ms).
    pub clock_skew_ms: u64,
    /// Partition detection/healing allowance (ms).
    pub partition_recovery_budget_ms: u64,
    /// Proven wall-clock convergence upper bound:
    /// `partition_recovery_budget_ms + (D + 1) * per_round_budget_ms + clock_skew_ms`.
    pub derived_max_convergence_ms: u64,
    /// Canonical content hash committing theorem ID, parameters, and bound.
    pub derivation_hash: ContentHash,
}

impl Oo2TopologyParameters {
    /// Validate OO.2 preconditions (`N >= 1`, `3 * f < N`, positive round delay)
    /// and derive the wall-clock convergence SLO envelope.
    pub fn derive_slo(&self) -> Result<Oo2DerivedSlo, ConvergenceError> {
        if self.profile_name.trim().is_empty() {
            return Err(ConvergenceError::InvalidOo2Topology {
                reason: "profile_name must be non-empty".to_string(),
            });
        }
        if self.fleet_size == 0 {
            return Err(ConvergenceError::InvalidOo2Topology {
                reason: "fleet_size must be >= 1".to_string(),
            });
        }
        let three_f = self.byzantine_faults.checked_mul(3).ok_or_else(|| {
            ConvergenceError::InvalidOo2Topology {
                reason: "3 * byzantine_faults overflowed usize".to_string(),
            }
        })?;
        if three_f >= self.fleet_size {
            return Err(ConvergenceError::InvalidOo2Topology {
                reason: format!(
                    "Byzantine assumption 3 * f < N violated: 3 * {} = {} >= {} (max f = {})",
                    self.byzantine_faults,
                    three_f,
                    self.fleet_size,
                    oo2_max_byzantine_faults(self.fleet_size)
                ),
            });
        }
        if self.per_round_message_delay_ms == 0 {
            return Err(ConvergenceError::InvalidOo2Topology {
                reason: "per_round_message_delay_ms must be > 0".to_string(),
            });
        }
        let min_honest_nodes = self.fleet_size - self.byzantine_faults;
        if self.honest_subgraph_diameter >= min_honest_nodes {
            return Err(ConvergenceError::InvalidOo2Topology {
                reason: format!(
                    "honest_subgraph_diameter ({}) must be < min_honest_nodes ({}) for a connected honest subgraph",
                    self.honest_subgraph_diameter, min_honest_nodes
                ),
            });
        }
        let guaranteed_rounds = self
            .honest_subgraph_diameter
            .checked_add(1)
            .ok_or_else(|| ConvergenceError::InvalidOo2Topology {
                reason: "honest_subgraph_diameter + 1 overflowed usize".to_string(),
            })?;
        let rounds_u64 =
            u64::try_from(guaranteed_rounds).map_err(|_| ConvergenceError::InvalidOo2Topology {
                reason: "guaranteed_rounds does not fit in u64".to_string(),
            })?;
        let per_round_budget_ms = self
            .per_round_message_delay_ms
            .checked_add(self.processing_variance_ms)
            .ok_or_else(|| ConvergenceError::InvalidOo2Topology {
                reason: "per_round_budget_ms overflowed u64".to_string(),
            })?;
        let rounds_total_ms = rounds_u64.checked_mul(per_round_budget_ms).ok_or_else(|| {
            ConvergenceError::InvalidOo2Topology {
                reason: "(D + 1) * per_round_budget_ms overflowed u64".to_string(),
            }
        })?;
        let derived_max_convergence_ms = self
            .partition_recovery_budget_ms
            .checked_add(rounds_total_ms)
            .and_then(|v| v.checked_add(self.clock_skew_ms))
            .ok_or_else(|| ConvergenceError::InvalidOo2Topology {
                reason: "derived_max_convergence_ms overflowed u64".to_string(),
            })?;

        let mut canonical = Vec::new();
        for s in [
            OO3_VALIDATION_SCHEMA_VERSION,
            OO2_PROOF_MODULE,
            OO2_CONVERGENCE_THEOREM,
            self.profile_name.as_str(),
        ] {
            canonical.extend_from_slice(&(s.len() as u64).to_be_bytes());
            canonical.extend_from_slice(s.as_bytes());
        }
        for n in [
            self.fleet_size as u64,
            self.byzantine_faults as u64,
            min_honest_nodes as u64,
            self.honest_subgraph_diameter as u64,
            rounds_u64,
            self.per_round_message_delay_ms,
            self.processing_variance_ms,
            per_round_budget_ms,
            self.clock_skew_ms,
            self.partition_recovery_budget_ms,
            derived_max_convergence_ms,
        ] {
            canonical.extend_from_slice(&n.to_be_bytes());
        }
        let derivation_hash = ContentHash::compute(&canonical);

        Ok(Oo2DerivedSlo {
            profile_name: self.profile_name.clone(),
            proof_module: OO2_PROOF_MODULE.to_string(),
            theorem_id: OO2_CONVERGENCE_THEOREM.to_string(),
            fleet_size: self.fleet_size,
            byzantine_faults: self.byzantine_faults,
            min_honest_nodes,
            honest_subgraph_diameter: self.honest_subgraph_diameter,
            guaranteed_rounds,
            per_round_budget_ms,
            clock_skew_ms: self.clock_skew_ms,
            partition_recovery_budget_ms: self.partition_recovery_budget_ms,
            derived_max_convergence_ms,
            derivation_hash,
        })
    }
}

impl Oo2DerivedSlo {
    /// Returns `true` iff OO.2's mathematically derived worst-case bound
    /// implies (is at or below) the operational target SLO in milliseconds.
    #[must_use]
    pub const fn implies_operational_slo(&self, operational_target_ms: u64) -> bool {
        self.derived_max_convergence_ms <= operational_target_ms
    }
}

/// Structured validation record comparing empirical convergence measurements
/// against an OO.2 proof-derived SLO envelope (`bd-cixqu.41.3`, `bd-cixqu.45`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Oo2EmpiricalValidation {
    pub schema_version: String,
    pub profile_name: String,
    pub theorem_id: String,
    pub derivation_hash: ContentHash,
    pub total_measurements: usize,
    pub sample_count: usize,
    pub unconverged_count: usize,
    pub derived_bound_ms: u64,
    pub configured_slo_ms: u64,
    pub observed_min_ms: u64,
    pub observed_p50_ms: u64,
    pub observed_p95_ms: u64,
    pub observed_p99_ms: u64,
    pub observed_max_ms: u64,
    /// Conservative deterministic 95% Student-t upper confidence bound on the
    /// sample mean convergence duration (ms, rounded up).
    pub mean_ci95_upper_ms: u64,
    pub slo_violations: usize,
    /// Measurements that either failed to converge or exceeded `derived_bound_ms`.
    pub proof_bound_violations: usize,
    /// True iff every completed measurement converged AND `observed_max_ms <= derived_bound_ms`
    /// AND `mean_ci95_upper_ms <= derived_bound_ms`.
    pub within_proof_bound: bool,
    pub safety_margin_ms: i64,
}

/// Conservative two-sided 95% Student-t critical value `t_{0.975, df}` scaled by 1000.
const fn student_t_95_milli(df: usize) -> u128 {
    match df {
        0 | 1 => 12_706,
        2 => 4_303,
        3 => 3_182,
        4 => 2_776,
        5 => 2_571,
        6 => 2_447,
        7 => 2_365,
        8 => 2_306,
        9 => 2_262,
        10..=14 => 2_228,
        15..=19 => 2_131,
        20..=29 => 2_086,
        30..=59 => 2_042,
        60..=119 => 2_000,
        _ => 1_980,
    }
}

/// Deterministic ceiling integer square root (`ceil(sqrt(n))`).
const fn isqrt_ceil_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    let floor = n.isqrt();
    if floor * floor == n { floor } else { floor + 1 }
}

/// Compute a deterministic, conservative 95% Student-t upper confidence bound
/// (in whole milliseconds, rounded up) for the mean of `samples_ms`.
fn mean_ci95_upper_bound_ms(samples_ms: &[u64]) -> u64 {
    let n = samples_ms.len() as u128;
    if n == 0 {
        return 0;
    }
    let sum_ms: u128 = samples_ms.iter().map(|&v| u128::from(v)).sum();
    if n == 1 {
        return samples_ms[0];
    }
    // Work in microseconds (1 ms = 1000 us) so integer rounding is sub-millisecond.
    let mean_us = (sum_ms * 1_000) / n;
    let sum_sq_diff_us: u128 = samples_ms
        .iter()
        .map(|&v| {
            let v_us = u128::from(v) * 1_000;
            let diff = v_us.abs_diff(mean_us);
            diff.saturating_mul(diff)
        })
        .fold(0u128, u128::saturating_add);
    let df = samples_ms.len() - 1;
    let denom = (df as u128).saturating_mul(n);
    let se_sq_us = sum_sq_diff_us.div_ceil(denom);
    let se_us = isqrt_ceil_u128(se_sq_us);
    let margin_us = se_us.saturating_mul(student_t_95_milli(df)).div_ceil(1_000);
    let upper_us = mean_us.saturating_add(margin_us);
    let upper_ms = upper_us.div_ceil(1_000);
    u64::try_from(upper_ms).unwrap_or(u64::MAX)
}

impl ConvergenceSloConfig {
    /// Construct a [`ConvergenceSloConfig`] whose `max_convergence_time_ms` is
    /// mathematically derived from OO.2's Lean 4 `O(D)` convergence theorem.
    pub fn from_oo2_proof(
        params: &Oo2TopologyParameters,
        artifacts_directory: PathBuf,
    ) -> Result<(Self, Oo2DerivedSlo), ConvergenceError> {
        let derived = params.derive_slo()?;
        let config = Self {
            max_convergence_time_ms: derived.derived_max_convergence_ms,
            artifacts_directory,
            detailed_tracking: true,
            statistical_analysis: StatisticalAnalysisConfig::default(),
        };
        Ok((config, derived))
    }
}

impl ConvergenceMeter {
    /// Validate completed empirical convergence measurements against an
    /// OO.2 proof-derived convergence envelope.
    pub fn validate_against_oo2_bound(
        &mut self,
        derived: &Oo2DerivedSlo,
    ) -> Result<Oo2EmpiricalValidation, ConvergenceError> {
        let stats = self.compute_statistics()?;
        let observed_durations: Vec<u64> = self
            .completed_measurements
            .iter()
            .filter(|m| m.is_converged())
            .filter_map(|m| m.convergence_duration_ms)
            .collect();
        let unconverged_count = self
            .completed_measurements
            .len()
            .saturating_sub(observed_durations.len());
        if observed_durations.is_empty() {
            return Err(ConvergenceError::NoConvergedMeasurements);
        }
        let observed_p50_ms = stats
            .percentiles
            .get("p50")
            .copied()
            .unwrap_or(stats.max_convergence_ms);
        let observed_p95_ms = stats
            .percentiles
            .get("p95")
            .copied()
            .unwrap_or(stats.max_convergence_ms);
        let observed_p99_ms = stats
            .percentiles
            .get("p99")
            .copied()
            .unwrap_or(stats.max_convergence_ms);
        let mean_ci95_upper_ms = mean_ci95_upper_bound_ms(&observed_durations);
        let duration_exceedances = observed_durations
            .iter()
            .filter(|&&d| d > derived.derived_max_convergence_ms)
            .count();
        let proof_bound_violations = unconverged_count.saturating_add(duration_exceedances);
        let within_proof_bound = proof_bound_violations == 0
            && stats.max_convergence_ms <= derived.derived_max_convergence_ms
            && mean_ci95_upper_ms <= derived.derived_max_convergence_ms;
        let safety_margin_ms = i128::from(derived.derived_max_convergence_ms)
            .saturating_sub(i128::from(stats.max_convergence_ms))
            .clamp(i128::from(i64::MIN), i128::from(i64::MAX))
            as i64;

        Ok(Oo2EmpiricalValidation {
            schema_version: OO3_VALIDATION_SCHEMA_VERSION.to_string(),
            profile_name: derived.profile_name.clone(),
            theorem_id: derived.theorem_id.clone(),
            derivation_hash: derived.derivation_hash,
            total_measurements: stats.total_measurements,
            sample_count: observed_durations.len(),
            unconverged_count,
            derived_bound_ms: derived.derived_max_convergence_ms,
            configured_slo_ms: self.config.max_convergence_time_ms,
            observed_min_ms: stats.min_convergence_ms,
            observed_p50_ms,
            observed_p95_ms,
            observed_p99_ms,
            observed_max_ms: stats.max_convergence_ms,
            mean_ci95_upper_ms,
            slo_violations: stats.slo_violations,
            proof_bound_violations,
            within_proof_bound,
            safety_margin_ms,
        })
    }
}

// ---------------------------------------------------------------------------
// Partition Profile Types for Convergence Gate
// ---------------------------------------------------------------------------

/// Fleet partition fault profile for testing convergence behavior.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetPartitionProfile {
    /// Profile description.
    pub description: String,
    /// Partition mode to simulate.
    pub partition_mode: String,
    /// Message success rate percentage.
    pub message_success_rate: u8,
    /// Local partition size (if applicable).
    pub local_partition_size: Option<usize>,
    /// Total fleet size (if applicable).
    pub total_fleet_size: Option<usize>,
    /// Whether convergence is expected under this profile.
    pub expected_convergence: bool,
    /// Convergence timeout in milliseconds.
    pub convergence_timeout_ms: Option<u64>,
    /// Reason why convergence is impossible (for negative test profiles).
    pub convergence_impossible_reason: Option<String>,
    /// Failure mode classification.
    pub failure_mode: Option<String>,
    /// Gate verdict to emit for this profile.
    pub gate_verdict: Option<String>,
}

/// Collection of fleet partition fault profiles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FleetPartitionProfiles {
    /// Schema version.
    pub schema_version: String,
    /// Description of the profiles.
    pub description: String,
    /// Creation timestamp.
    pub created_at: String,
    /// Profile definitions indexed by name.
    pub profiles: BTreeMap<String, FleetPartitionProfile>,
    /// Gate configuration.
    pub gate_configuration: PartitionGateConfig,
}

/// Configuration for the convergence gate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionGateConfig {
    /// Quorum threshold percentage.
    pub quorum_threshold_percent: u8,
    /// Minimum required nodes.
    pub minimum_required_nodes: usize,
    /// Profile names that make convergence impossible.
    pub convergence_impossible_profiles: Vec<String>,
    /// Whether to block SLO publication when convergence is impossible.
    pub slo_publication_blocked_on_impossible: bool,
    /// Whether to report failure details in run manifest.
    pub manifest_failure_reporting: bool,
}

/// Result of convergence gate evaluation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConvergenceGateResult {
    /// Profile name that was evaluated.
    pub profile_name: String,
    /// Gate verdict: "convergence-possible", "convergence-impossible", "convergence-degraded".
    pub gate_verdict: String,
    /// Whether convergence is possible under this profile.
    pub convergence_possible: bool,
    /// SLO publication status.
    pub slo_publication_status: String,
    /// Reason for the verdict.
    pub verdict_reason: String,
    /// Failure mode if applicable.
    pub failure_mode: Option<String>,
    /// Gate evaluation timestamp.
    pub evaluation_timestamp: SystemTime,
    /// Profile details that led to this result.
    pub profile_details: FleetPartitionProfile,
}

/// Convergence gate that evaluates partition profiles and emits verdicts.
#[derive(Debug)]
pub struct ConvergenceGate {
    /// Loaded partition profiles.
    pub partition_profiles: FleetPartitionProfiles,
    /// Path to the partition profiles file.
    pub profiles_file_path: PathBuf,
    /// Gate evaluation history.
    pub evaluation_history: Vec<ConvergenceGateResult>,
}

impl ConvergenceGate {
    /// Load convergence gate from partition profiles file.
    pub fn load_from_file(profiles_file_path: PathBuf) -> Result<Self, ConvergenceError> {
        let profiles_content = fs::read_to_string(&profiles_file_path).map_err(|e| {
            ConvergenceError::PartitionProfileLoadError {
                reason: format!("Failed to read profiles file: {}", e),
            }
        })?;

        let partition_profiles: FleetPartitionProfiles = serde_json::from_str(&profiles_content)
            .map_err(|e| ConvergenceError::PartitionProfileLoadError {
                reason: format!("Failed to parse profiles JSON: {}", e),
            })?;

        Ok(Self {
            partition_profiles,
            profiles_file_path,
            evaluation_history: Vec::new(),
        })
    }

    /// Evaluate convergence possibility under a given partition profile.
    ///
    /// This is the core gate logic that implements the NEGATIVE TEST requirement:
    /// under permanent_split profile, it MUST emit 'convergence-impossible' verdict.
    pub fn evaluate_profile(
        &mut self,
        profile_name: &str,
    ) -> Result<ConvergenceGateResult, ConvergenceError> {
        let profile = self
            .partition_profiles
            .profiles
            .get(profile_name)
            .ok_or_else(|| ConvergenceError::PartitionProfileNotFound {
                profile_name: profile_name.to_string(),
            })?
            .clone();

        // Determine gate verdict and convergence possibility
        let (gate_verdict, convergence_possible, verdict_reason, slo_publication_status) =
            if !profile.expected_convergence {
                // NEGATIVE TEST: Profile indicates convergence is impossible
                let verdict = profile
                    .gate_verdict
                    .as_deref()
                    .unwrap_or("convergence-impossible");
                let reason = profile
                    .convergence_impossible_reason
                    .as_deref()
                    .unwrap_or("partition profile indicates convergence impossible");
                let publication_status = if self
                    .partition_profiles
                    .gate_configuration
                    .slo_publication_blocked_on_impossible
                {
                    "blocked-convergence-impossible"
                } else {
                    "allowed-despite-impossible"
                };
                (
                    verdict.to_string(),
                    false,
                    reason.to_string(),
                    publication_status.to_string(),
                )
            } else if profile.message_success_rate < 50 {
                // Degraded but potentially possible
                (
                    "convergence-degraded".to_string(),
                    true,
                    format!(
                        "degraded conditions with {}% message success rate",
                        profile.message_success_rate
                    ),
                    "allowed-degraded-conditions".to_string(),
                )
            } else {
                // Normal convergence expected
                (
                    "convergence-possible".to_string(),
                    true,
                    "normal convergence conditions".to_string(),
                    "allowed-normal-conditions".to_string(),
                )
            };

        // Check quorum requirements if partition sizes are specified
        let (final_verdict, final_possible, final_reason) =
            if let (Some(local_size), Some(total_size)) =
                (profile.local_partition_size, profile.total_fleet_size)
            {
                let quorum_required = (total_size
                    * self
                        .partition_profiles
                        .gate_configuration
                        .quorum_threshold_percent as usize)
                    / 100;
                let min_required = self
                    .partition_profiles
                    .gate_configuration
                    .minimum_required_nodes;
                let effective_required = quorum_required.max(min_required);

                if local_size < effective_required {
                    // Quorum impossible - REFUSE convergence.
                    let quorum_reason = format!(
                        "quorum impossible: local partition {} < required {}",
                        local_size, effective_required
                    );
                    // Preserve a profile's declared impossibility reason instead of
                    // letting the quorum check shadow it: when the base verdict was
                    // already impossible, compose both so the audit trail keeps the
                    // declared context alongside the quorum failure (bd-mty3t).
                    let composed_reason = if !convergence_possible && !verdict_reason.is_empty() {
                        format!("{verdict_reason}; {quorum_reason}")
                    } else {
                        quorum_reason
                    };
                    ("convergence-impossible".to_string(), false, composed_reason)
                } else {
                    (gate_verdict, convergence_possible, verdict_reason)
                }
            } else {
                (gate_verdict, convergence_possible, verdict_reason)
            };

        let result = ConvergenceGateResult {
            profile_name: profile_name.to_string(),
            gate_verdict: final_verdict,
            convergence_possible: final_possible,
            slo_publication_status,
            verdict_reason: final_reason,
            failure_mode: profile.failure_mode.clone(),
            evaluation_timestamp: SystemTime::now(),
            profile_details: profile,
        };

        // Store in evaluation history
        self.evaluation_history.push(result.clone());

        Ok(result)
    }

    /// Check if convergence is impossible under a profile (NEGATIVE TEST).
    pub fn is_convergence_impossible(
        &mut self,
        profile_name: &str,
    ) -> Result<bool, ConvergenceError> {
        let result = self.evaluate_profile(profile_name)?;
        Ok(!result.convergence_possible)
    }

    /// Generate run manifest entry for convergence gate results.
    pub fn generate_run_manifest_entry(&self, profile_name: &str) -> Option<serde_json::Value> {
        self
            .evaluation_history
            .iter()
            .rev()
            .find(|r| r.profile_name == profile_name)
            .map(|latest_result| serde_json::json!({
                "convergence_gate": {
                    "profile_name": latest_result.profile_name,
                    "gate_verdict": latest_result.gate_verdict,
                    "convergence_possible": latest_result.convergence_possible,
                    "slo_publication_status": latest_result.slo_publication_status,
                    "verdict_reason": latest_result.verdict_reason,
                    "failure_mode": latest_result.failure_mode,
                    "evaluation_timestamp": latest_result.evaluation_timestamp.duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs()).unwrap_or(0),
                    "partition_profile_file": self.profiles_file_path.to_string_lossy()
                }
            }))
    }

    /// Get the latest evaluation result for a profile.
    pub fn get_latest_result(&self, profile_name: &str) -> Option<&ConvergenceGateResult> {
        self.evaluation_history
            .iter()
            .rev()
            .find(|r| r.profile_name == profile_name)
    }

    /// Check if SLO publication should be blocked for a profile.
    pub fn should_block_slo_publication(
        &mut self,
        profile_name: &str,
    ) -> Result<bool, ConvergenceError> {
        let result = self.evaluate_profile(profile_name)?;
        Ok(!result.convergence_possible
            && self
                .partition_profiles
                .gate_configuration
                .slo_publication_blocked_on_impossible)
    }
}

/// Compute percentile from sorted vector.
fn compute_percentile(sorted_values: &[u64], percentile: f64) -> u64 {
    if sorted_values.is_empty() {
        return 0;
    }

    let index = (percentile / 100.0) * (sorted_values.len() as f64 - 1.0);
    let lower_index = index.floor() as usize;
    let upper_index = index.ceil() as usize;

    if lower_index == upper_index {
        sorted_values[lower_index]
    } else {
        let weight = index - lower_index as f64;
        let lower_value = sorted_values[lower_index] as f64;
        let upper_value = sorted_values[upper_index] as f64;
        (lower_value + weight * (upper_value - lower_value)) as u64
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn test_config() -> ConvergenceSloConfig {
        let temp_dir = TempDir::new().expect("constructor with valid inputs");
        ConvergenceSloConfig {
            max_convergence_time_ms: 500,
            artifacts_directory: temp_dir.path().to_path_buf(),
            detailed_tracking: true,
            statistical_analysis: StatisticalAnalysisConfig::default(),
        }
    }

    fn test_decision() -> QuarantineDecision {
        use crate::security_epoch::SecurityEpoch;

        QuarantineDecision::new(
            "test-extension".to_string(),
            "Test quarantine".to_string(),
            NodeId("originator".to_string()),
            1,
            SecurityEpoch::from_raw(1),
        )
    }

    #[test]
    fn test_convergence_measurement_creation() {
        let decision = test_decision();
        let measurement = ConvergenceMeasurement::new(&decision, 3);

        assert_eq!(measurement.extension_id, "test-extension");
        assert_eq!(measurement.total_instances, 3);
        assert!(!measurement.is_converged());
        assert_eq!(measurement.convergence_progress(), (0, 2)); // 3 instances - 1 originator
    }

    #[test]
    fn test_measurement_convergence() {
        let decision = test_decision();
        let mut measurement = ConvergenceMeasurement::new(&decision, 3);

        let ack_time_1 = Instant::now();
        let ack_time_2 = ack_time_1 + Duration::from_millis(10);

        measurement.record_acknowledgment(NodeId("instance-1".to_string()), ack_time_1);
        assert!(!measurement.is_converged());
        assert_eq!(measurement.convergence_progress(), (1, 2));

        measurement.record_acknowledgment(NodeId("instance-2".to_string()), ack_time_2);
        assert!(measurement.is_converged());
        assert!(measurement.convergence_duration_ms.is_some());
    }

    #[test]
    fn test_slo_evaluation() {
        let decision = test_decision();
        let mut measurement = ConvergenceMeasurement::new(&decision, 2);

        let ack_time = measurement.decision_start_time + Duration::from_millis(100);
        measurement.record_acknowledgment(NodeId("instance-1".to_string()), ack_time);

        measurement.evaluate_slo(500);
        assert_eq!(measurement.slo_met, Some(true));

        measurement.evaluate_slo(50);
        assert_eq!(measurement.slo_met, Some(false));
    }

    #[test]
    fn test_convergence_meter_basic_flow() {
        let config = test_config();
        let mut meter = ConvergenceMeter::new(config);

        let decision = test_decision();
        meter
            .start_measurement(&decision, 3)
            .expect("operation should succeed for valid inputs");

        assert_eq!(meter.active_measurements.len(), 1);
        assert_eq!(meter.completed_measurements.len(), 0);

        let ack_time_1 = Instant::now();
        let ack_time_2 = ack_time_1 + Duration::from_millis(10);

        // First acknowledgment
        let converged = meter
            .record_acknowledgment(
                decision.evidence_hash,
                NodeId("instance-1".to_string()),
                ack_time_1,
            )
            .expect("operation should succeed for valid inputs");
        assert!(!converged);
        assert_eq!(meter.active_measurements.len(), 1);

        // Second acknowledgment - should trigger convergence
        let converged = meter
            .record_acknowledgment(
                decision.evidence_hash,
                NodeId("instance-2".to_string()),
                ack_time_2,
            )
            .expect("operation should succeed for valid inputs");
        assert!(converged);
        assert_eq!(meter.active_measurements.len(), 0);
        assert_eq!(meter.completed_measurements.len(), 1);
    }

    #[test]
    fn test_statistical_analysis() {
        let config = ConvergenceSloConfig {
            statistical_analysis: StatisticalAnalysisConfig {
                min_sample_size: 3,
                ..Default::default()
            },
            ..test_config()
        };
        let mut meter = ConvergenceMeter::new(config);

        // Add several completed measurements
        for i in 0..5 {
            let mut measurement = ConvergenceMeasurement::new(&test_decision(), 2);
            measurement.convergence_duration_ms = Some((i + 1) * 100); // 100, 200, 300, 400, 500ms
            measurement.convergence_time = Some(Instant::now());
            measurement.evaluate_slo(350);
            meter.completed_measurements.push(measurement);
        }

        let statistics = meter
            .compute_statistics()
            .expect("operation should succeed for valid inputs");
        assert_eq!(statistics.total_measurements, 5);
        assert_eq!(statistics.converged_count, 5);
        assert_eq!(statistics.slo_violations, 2); // 400ms and 500ms exceed 350ms threshold
        assert_eq!(statistics.min_convergence_ms, 100);
        assert_eq!(statistics.max_convergence_ms, 500);
        assert_eq!(statistics.average_convergence_ms, 300.0);
    }

    #[test]
    fn test_percentile_computation() {
        let values = vec![100, 200, 300, 400, 500];

        assert_eq!(compute_percentile(&values, 0.0), 100);
        assert_eq!(compute_percentile(&values, 50.0), 300);
        assert_eq!(compute_percentile(&values, 100.0), 500);
        assert_eq!(compute_percentile(&values, 25.0), 200);
        assert_eq!(compute_percentile(&values, 75.0), 400);
    }

    #[test]
    fn test_measurement_not_found_error() {
        let config = test_config();
        let mut meter = ConvergenceMeter::new(config);

        let nonexistent_hash = ContentHash::compute(b"nonexistent");
        let result = meter.record_acknowledgment(
            nonexistent_hash,
            NodeId("instance-1".to_string()),
            Instant::now(),
        );

        assert!(matches!(
            result,
            Err(ConvergenceError::MeasurementNotFound { .. })
        ));
    }

    #[test]
    fn test_insufficient_sample_size_error() {
        let config = ConvergenceSloConfig {
            statistical_analysis: StatisticalAnalysisConfig {
                min_sample_size: 10,
                ..Default::default()
            },
            ..test_config()
        };
        let mut meter = ConvergenceMeter::new(config);

        // Add only 5 measurements (less than required 10)
        for i in 0..5 {
            let mut measurement = ConvergenceMeasurement::new(&test_decision(), 2);
            measurement.convergence_duration_ms = Some((i + 1) * 100);
            measurement.convergence_time = Some(Instant::now());
            meter.completed_measurements.push(measurement);
        }

        let result = meter.compute_statistics();
        assert!(matches!(
            result,
            Err(ConvergenceError::InsufficientSampleSize { .. })
        ));
    }

    #[test]
    fn test_measurement_summary() {
        let config = test_config();
        let mut meter = ConvergenceMeter::new(config);

        // Add some active and completed measurements
        let decision = test_decision();
        meter
            .start_measurement(&decision, 3)
            .expect("operation should succeed for valid inputs");

        let mut completed_measurement = ConvergenceMeasurement::new(&decision, 2);
        completed_measurement.convergence_duration_ms = Some(100);
        completed_measurement.convergence_time = Some(Instant::now());
        meter.completed_measurements.push(completed_measurement);

        let summary = meter.get_measurement_summary();
        assert_eq!(summary.active_measurements, 1);
        assert_eq!(summary.completed_measurements, 1);
        assert_eq!(summary.total_measurements, 2);
        assert!(!summary.latest_statistics_available);
    }

    /// Build a single-profile gate for the quorum-reason tests below.
    fn single_profile_gate(name: &str, profile: FleetPartitionProfile) -> ConvergenceGate {
        let config = PartitionGateConfig {
            quorum_threshold_percent: 50,
            minimum_required_nodes: 2,
            convergence_impossible_profiles: vec![],
            slo_publication_blocked_on_impossible: true,
            manifest_failure_reporting: true,
        };
        let mut profiles = BTreeMap::new();
        profiles.insert(name.to_string(), profile);
        ConvergenceGate {
            partition_profiles: FleetPartitionProfiles {
                schema_version: "v1".to_string(),
                description: "reason-composition test".to_string(),
                created_at: "2024-01-01T00:00:00Z".to_string(),
                profiles,
                gate_configuration: config,
            },
            profiles_file_path: PathBuf::from("/tmp/reason_test.json"),
            evaluation_history: Vec::new(),
        }
    }

    fn declared_impossible_profile(
        reason: &str,
        local: usize,
        total: usize,
    ) -> FleetPartitionProfile {
        FleetPartitionProfile {
            description: "declared impossible".to_string(),
            partition_mode: "degraded".to_string(),
            message_success_rate: 0,
            local_partition_size: Some(local),
            total_fleet_size: Some(total),
            expected_convergence: false,
            convergence_timeout_ms: None,
            convergence_impossible_reason: Some(reason.to_string()),
            failure_mode: Some("quorum_impossible".to_string()),
            gate_verdict: Some("convergence-impossible".to_string()),
        }
    }

    // bd-mty3t: when a profile is BOTH declared-impossible and fails quorum, the
    // quorum check used to overwrite (shadow) the declared reason. The composed
    // reason must now carry the declared context alongside the quorum failure.
    #[test]
    fn quorum_failure_preserves_declared_impossible_reason() {
        // local=1 < required 3 (50% of 7) AND the profile declares its own reason.
        let profile = declared_impossible_profile("permanent_network_partition", 1, 7);
        let mut gate = single_profile_gate("split", profile);
        let result = gate.evaluate_profile("split").expect("evaluation succeeds");

        assert!(!result.convergence_possible);
        assert_eq!(result.gate_verdict, "convergence-impossible");
        assert!(
            result
                .verdict_reason
                .contains("permanent_network_partition"),
            "declared reason must survive the quorum override: {}",
            result.verdict_reason
        );
        assert!(
            result.verdict_reason.contains("quorum impossible"),
            "quorum failure must still be reported: {}",
            result.verdict_reason
        );
    }

    #[test]
    fn declared_reason_unchanged_when_quorum_is_met() {
        // local=3 >= required 3, so the quorum branch does not fire; the declared
        // reason stands alone with no quorum suffix.
        let profile = declared_impossible_profile("manual_quarantine", 3, 7);
        let mut gate = single_profile_gate("held", profile);
        let result = gate.evaluate_profile("held").expect("evaluation succeeds");

        assert_eq!(result.verdict_reason, "manual_quarantine");
        assert!(!result.verdict_reason.contains("quorum impossible"));
    }

    #[test]
    fn quorum_reason_has_no_prefix_without_a_declared_reason() {
        // A healthy profile (no declared reason) that fails quorum must report the
        // bare quorum reason — no spurious "; " composition.
        let profile = FleetPartitionProfile {
            description: "healthy but under quorum".to_string(),
            partition_mode: "degraded".to_string(),
            message_success_rate: 90,
            local_partition_size: Some(2),
            total_fleet_size: Some(7),
            expected_convergence: true,
            convergence_timeout_ms: Some(1000),
            convergence_impossible_reason: None,
            failure_mode: None,
            gate_verdict: None,
        };
        let mut gate = single_profile_gate("under", profile);
        let result = gate.evaluate_profile("under").expect("evaluation succeeds");

        assert_eq!(
            result.verdict_reason,
            "quorum impossible: local partition 2 < required 3"
        );
    }
}
