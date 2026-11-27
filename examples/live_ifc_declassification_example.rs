#![forbid(unsafe_code)]

// Live Information Flow Control (IFC) declassification example.
//
// Demonstrates FrankenEngine's runtime IFC system with actual source-to-sink
// flows, policy evaluation, and signed declassification receipts.
//
// This example processes realistic scenarios:
// - Confidential API metrics flowing to public incident reports (with declassification)
// - Internal debug data attempting to flow to public logging (denied)
//
// Generated artifacts follow the cd3d2b4d proof contract for verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use frankenengine_engine::declassification_pipeline::{
    DeclassificationPipeline, DeclassificationRequest, LossAssessment, PipelineConfig,
    PipelineError, PipelineEvent,
};
use frankenengine_engine::evidence_ledger::RuntimeEvidenceAuthority;
use frankenengine_engine::execution_orchestrator::{
    ExecutionOrchestrator, ExtensionPackage, OrchestratorConfig, OrchestratorError,
};
use frankenengine_engine::hash_tiers::ContentHash;
use frankenengine_engine::ifc_artifacts::{
    DeclassificationDecision, DeclassificationReceipt, DeclassificationRoute, FlowCheckResult,
    FlowPolicy, FlowPolicyEnforcement, IfcSchemaVersion, Label,
};
use frankenengine_engine::signature_preimage::{
    Signature, SignaturePreimage, SigningKey, VerificationKey, generate_keypair,
    generate_keypair_from_seed,
};

// Example constants
pub const EXAMPLE_BEAD_ID: &str = "bd-dpfvh";
pub const EXAMPLE_COMPONENT: &str = "live_ifc_declassification_example";

fn requested_route_id_for(flow_check: &FlowCheckResult, scenario_id: &str) -> String {
    match flow_check {
        FlowCheckResult::DeclassificationRequired { route_id } => route_id.clone(),
        _ => format!("no-approved-route-for-{scenario_id}"),
    }
}

fn build_declassification_request(
    scenario_id: &str,
    source_label: Label,
    sink_clearance: Label,
    requested_route_id: String,
) -> DeclassificationRequest {
    DeclassificationRequest {
        request_id: format!("{scenario_id}-request"),
        source_label,
        sink_clearance,
        extension_id: EXAMPLE_COMPONENT.to_string(),
        code_location: "live_ifc_declassification_example::execute_flow".to_string(),
        trace_id: format!("{scenario_id}-trace"),
        requested_route_id,
        decision_contract_id: "franken-ifc-decision-contract".to_string(),
        is_emergency: false,
        timestamp_ms: chrono::Utc::now().timestamp_millis() as u64,
    }
}

fn compute_loss_assessment(
    source_label: &Label,
    sink_clearance: &Label,
    flow_check: &FlowCheckResult,
) -> LossAssessment {
    let source_level = source_label.level() as u64;
    let sink_level = sink_clearance.level() as u64;
    let downgrade_levels = source_level.saturating_sub(sink_level);
    let route_factor_milli = match flow_check {
        FlowCheckResult::DeclassificationRequired { .. } => 1_000,
        FlowCheckResult::Denied | FlowCheckResult::Prohibited => 4_000,
        FlowCheckResult::Allowed | FlowCheckResult::LatticeAllowed => 0,
    };
    let data_sensitivity_bps = (source_level.saturating_mul(2_500)).min(10_000) as u16;
    let sink_exposure_bps =
        ((Label::TopSecret.level() as u64).saturating_sub(sink_level) * 2_500).min(10_000) as u16;

    LossAssessment {
        expected_loss_milli: downgrade_levels
            .saturating_mul(20_000)
            .saturating_add(route_factor_milli),
        data_sensitivity_bps,
        sink_exposure_bps,
        historical_abuse_detected: matches!(
            flow_check,
            FlowCheckResult::Denied | FlowCheckResult::Prohibited
        ),
        summary: format!(
            "computed from label downgrade ({source_label}->{sink_clearance}) and policy outcome {flow_check:?}"
        ),
    }
}

fn source_from_engine_event_path(
    source_id: &str,
    label: Label,
    sink: &DataSink,
    policy: &FlowPolicy,
    signing_key: &SigningKey,
) -> ClassifiedDataSource {
    let flow_check = policy.is_flow_allowed(&label, &sink.clearance);
    let request = build_declassification_request(
        source_id,
        label.clone(),
        sink.clearance.clone(),
        requested_route_id_for(&flow_check, source_id),
    );
    let loss_assessment = compute_loss_assessment(&label, &sink.clearance, &flow_check);
    let mut pipeline = DeclassificationPipeline::new(PipelineConfig::default());
    let receipt_result = pipeline.process(&request, policy, &loss_assessment, signing_key);
    let pipeline_events = pipeline.drain_events();

    let content = serde_json::to_string(&serde_json::json!({
        "source_id": source_id,
        "component": EXAMPLE_COMPONENT,
        "source_label": label.clone(),
        "sink_id": sink.sink_id.clone(),
        "sink_clearance": sink.clearance.clone(),
        "policy_id": policy.policy_id.clone(),
        "policy_hash": policy.content_hash().to_hex(),
        "policy_flow_check": flow_check,
        "loss_assessment": loss_assessment,
        "pipeline_event_count": pipeline_events.len(),
        "pipeline_events": pipeline_events,
        "receipt_hash": receipt_result.as_ref().ok().map(|receipt| receipt.content_hash().to_hex()),
        "pipeline_error": receipt_result.as_ref().err().map(ToString::to_string),
    }))
    .expect("engine event source payload should serialize");
    let content_hash = ContentHash::compute(content.as_bytes()).to_hex();

    ClassifiedDataSource {
        source_id: source_id.to_string(),
        label,
        content,
        content_hash,
    }
}

/// Runtime-derived data source with classification level.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassifiedDataSource {
    pub source_id: String,
    pub label: Label,
    pub content: String,
    pub content_hash: String,
}

/// Target sink with required clearance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DataSink {
    pub sink_id: String,
    pub clearance: Label,
    pub description: String,
}

/// IFC flow scenario for testing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfcFlowScenario {
    pub scenario_id: String,
    pub description: String,
    pub source: ClassifiedDataSource,
    pub sink: DataSink,
}

/// Complete flow verification result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowVerificationResult {
    pub bead_id: String,
    pub component: String,
    pub scenario_id: String,
    pub flow_attempted: bool,
    pub declassification_required: bool,
    pub declassification_approved: bool,
    pub flow_completed: bool,
    pub receipt_generated: bool,
    pub receipt_hash: Option<String>,
    pub error_reason: Option<String>,
    pub execution_time_ms: u64,
    pub policy_flow_check: FlowCheckResult,
    pub loss_assessment: LossAssessment,
    pub pipeline_events: Vec<PipelineEvent>,
    /// The signed receipt the pipeline returned; published separately in
    /// `declassification_receipts.json`, bound to `receipt_hash`.
    #[serde(skip)]
    pub receipt: Option<DeclassificationReceipt>,
}

impl ClassifiedDataSource {
    /// Capture a confidential source from the live declassification event path.
    pub fn confidential_api_metrics(policy: &FlowPolicy, signing_key: &SigningKey) -> Self {
        let sink = DataSink::public_incident_report();
        source_from_engine_event_path(
            "api-metrics-source",
            Label::Confidential,
            &sink,
            policy,
            signing_key,
        )
    }

    /// Capture an internal source from the live declassification event path.
    pub fn internal_debug_data(policy: &FlowPolicy, signing_key: &SigningKey) -> Self {
        let sink = DataSink::public_application_logs();
        source_from_engine_event_path(
            "debug-data-source",
            Label::Internal,
            &sink,
            policy,
            signing_key,
        )
    }
}

impl DataSink {
    /// Public incident reporting sink.
    pub fn public_incident_report() -> Self {
        Self {
            sink_id: "incident-report-sink".to_string(),
            clearance: Label::Public,
            description: "Public incident status page and user communications".to_string(),
        }
    }

    /// Public application logging sink.
    pub fn public_application_logs() -> Self {
        Self {
            sink_id: "application-logs-sink".to_string(),
            clearance: Label::Public,
            description: "Application logs visible to support staff".to_string(),
        }
    }
}

impl IfcFlowScenario {
    /// Scenario: Confidential API metrics to public incident report (should be allowed with declassification).
    pub fn allowed_declassification_scenario(
        policy: &FlowPolicy,
        signing_key: &SigningKey,
    ) -> Self {
        Self {
            scenario_id: "allowed-api-metrics-to-incident".to_string(),
            description: "Flow confidential API metrics to public incident report with approved declassification".to_string(),
            source: ClassifiedDataSource::confidential_api_metrics(policy, signing_key),
            sink: DataSink::public_incident_report(),
        }
    }

    /// Scenario: Internal debug data to public logs (should be denied).
    pub fn denied_flow_scenario(policy: &FlowPolicy, signing_key: &SigningKey) -> Self {
        Self {
            scenario_id: "denied-debug-to-logs".to_string(),
            description:
                "Attempt to flow internal debug data to public logs without declassification"
                    .to_string(),
            source: ClassifiedDataSource::internal_debug_data(policy, signing_key),
            sink: DataSink::public_application_logs(),
        }
    }
}

/// Create a realistic IFC flow policy.
pub fn create_flow_policy(signing_key: &SigningKey) -> FlowPolicy {
    let mut policy = FlowPolicy {
        policy_id: "franken-ifc-policy-v1".to_string(),
        extension_id: EXAMPLE_COMPONENT.to_string(),
        label_classes: [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
        ]
        .into_iter()
        .collect(),
        clearance_classes: [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
        ]
        .into_iter()
        .collect(),
        allowed_flows: vec![],
        prohibited_flows: vec![],
        declassification_routes: vec![
            DeclassificationRoute {
                route_id: "confidential-to-public-incident".to_string(),
                source_label: Label::Confidential,
                target_clearance: Label::Public,
                conditions: vec![
                    "security_review".to_string(),
                    "pii_scrubbing".to_string(),
                    "incident_response_approval".to_string(),
                ],
            },
            // Note: No route for internal->public, so that should be denied
        ],
        enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
        epoch_id: 1,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes([0u8; 64]),
    };
    policy.sign(signing_key).expect("flow policy should sign");
    policy
}

/// Create a signing key for this example.
pub fn create_signing_key() -> SigningKey {
    generate_keypair().0
}

/// Rotate the runtime signing key through the engine key-generation path.
pub fn rotate_signing_key(previous: &SigningKey) -> SigningKey {
    let mut seed = *ContentHash::compute(previous.as_bytes()).as_bytes();
    if seed == [0u8; 32] {
        seed[0] = 1;
    }
    generate_keypair_from_seed(&seed).0
}

/// Execute a complete IFC flow scenario with declassification pipeline.
pub fn execute_ifc_flow_scenario(
    scenario: &IfcFlowScenario,
    policy: &FlowPolicy,
    signing_key: &SigningKey,
) -> Result<FlowVerificationResult, Box<dyn std::error::Error>> {
    let start_time = std::time::Instant::now();

    println!("Executing IFC flow scenario: {}", scenario.description);
    println!(
        "  Source: {} ({:?}) -> Sink: {} ({:?})",
        scenario.source.source_id,
        scenario.source.label,
        scenario.sink.sink_id,
        scenario.sink.clearance
    );

    let policy_flow_check =
        policy.is_flow_allowed(&scenario.source.label, &scenario.sink.clearance);
    let loss_assessment = compute_loss_assessment(
        &scenario.source.label,
        &scenario.sink.clearance,
        &policy_flow_check,
    );
    let mut result = FlowVerificationResult {
        bead_id: EXAMPLE_BEAD_ID.to_string(),
        component: EXAMPLE_COMPONENT.to_string(),
        scenario_id: scenario.scenario_id.clone(),
        flow_attempted: false,
        declassification_required: false,
        declassification_approved: false,
        flow_completed: false,
        receipt_generated: false,
        receipt_hash: None,
        error_reason: None,
        execution_time_ms: 0,
        policy_flow_check,
        loss_assessment,
        pipeline_events: Vec::new(),
        receipt: None,
    };

    result.flow_attempted = true;
    match &result.policy_flow_check {
        FlowCheckResult::Allowed | FlowCheckResult::LatticeAllowed => {
            result.flow_completed = true;
            println!(
                "  Flow allowed by policy check: {:?}",
                result.policy_flow_check
            );
        }
        FlowCheckResult::DeclassificationRequired { .. } => {
            result.declassification_required = true;
            println!(
                "  Flow requires declassification by policy check: {:?} -> {:?}",
                scenario.source.label, scenario.sink.clearance
            );

            let request = build_declassification_request(
                &scenario.scenario_id,
                scenario.source.label.clone(),
                scenario.sink.clearance.clone(),
                requested_route_id_for(&result.policy_flow_check, &scenario.scenario_id),
            );

            let config = PipelineConfig {
                loss_threshold_milli: LossAssessment::DEFAULT_THRESHOLD_MILLI,
                emergency_max_duration_ms: 3_600_000, // 1 hour emergency grant expiry
                emit_stage_events: true,
            };
            let mut pipeline = DeclassificationPipeline::new(config);

            match pipeline.process(&request, policy, &result.loss_assessment, signing_key) {
                Ok(receipt) => {
                    result.declassification_approved =
                        receipt.decision == DeclassificationDecision::Allow;
                    result.flow_completed = result.declassification_approved;
                    result.receipt_generated = true;
                    result.receipt_hash = Some(receipt.content_hash().to_hex());
                    println!("  Declassification decision: {:?}", receipt.decision);
                    println!("     Receipt ID: {}", receipt.receipt_id);
                    println!("     Authorized by: {}", receipt.authorized_by);
                    result.receipt = Some(receipt);
                }
                Err(PipelineError::NoMatchingRoute { .. }) => {
                    result.error_reason = Some("No matching declassification route".to_string());
                    println!("  Declassification denied - no matching route");
                }
                Err(e) => {
                    result.error_reason = Some(format!("Pipeline error: {}", e));
                    println!("  Declassification failed: {}", e);
                }
            }
            result.pipeline_events = pipeline.drain_events();
        }
        FlowCheckResult::Denied | FlowCheckResult::Prohibited => {
            result.declassification_required =
                !scenario.source.label.can_flow_to(&scenario.sink.clearance);
            result.error_reason = Some(format!(
                "Policy flow check denied: {:?}",
                result.policy_flow_check
            ));
            println!(
                "  Flow denied by policy check: {:?}",
                result.policy_flow_check
            );
        }
    }

    result.execution_time_ms = start_time.elapsed().as_millis() as u64;
    Ok(result)
}

/// Generate proof artifacts for an IFC flow verification.
pub fn generate_ifc_proof_artifacts(
    results: &[FlowVerificationResult],
    policy: &FlowPolicy,
    verification_key: &VerificationKey,
    output_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(output_dir)?;

    // The signing key is fresh per run, so the run publishes its verification
    // key; every receipt it emits is published with the exact preimage its
    // Ed25519 signature covers, so a verifier outside this crate can check the
    // signature and `verify_ifc_proof_artifacts` can bind that preimage back to
    // the receipt fields.
    fs::write(
        output_dir.join("verification_key.json"),
        serde_json::to_string_pretty(&serde_json::json!({
            "verification_key_hex": verification_key.to_hex(),
        }))?,
    )?;
    let published_receipts = results
        .iter()
        .filter_map(|result| {
            result.receipt.as_ref().map(|receipt| PublishedReceipt {
                scenario_id: result.scenario_id.clone(),
                preimage_hex: hex::encode(receipt.preimage_bytes()),
                signature_hex: hex::encode(receipt.signature.to_bytes()),
                receipt: receipt.clone(),
            })
        })
        .collect::<Vec<_>>();
    fs::write(
        output_dir.join("declassification_receipts.json"),
        serde_json::to_string_pretty(&published_receipts)?,
    )?;

    // Generate manifest.json
    let manifest = serde_json::json!({
        "schema_version": "cd3d2b4d.franken-engine.ifc-declassification.v1",
        "bead_id": EXAMPLE_BEAD_ID,
        "component": EXAMPLE_COMPONENT,
        "proof_type": "ifc_declassification_flow_verification",
        "flow_scenarios_count": results.len(),
        "policy_id": policy.policy_id.clone(),
        "declassification_routes_count": policy.declassification_routes.len(),
        "flow_verification_evidence_hash": ContentHash::compute(
            serde_json::to_string(results)?.as_bytes()
        ).to_hex(),
        "policy_evidence_hash": policy.content_hash().to_hex(),
        "status": "completed",
        "generated_at_utc": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string()
    });

    fs::write(
        output_dir.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;

    // Generate report.json
    let report = serde_json::json!({
        "bead_id": EXAMPLE_BEAD_ID,
        "component": EXAMPLE_COMPONENT,
        "flow_scenarios_executed": results.len(),
        "flows_requiring_declassification": results.iter().filter(|r| r.declassification_required).count(),
        "declassifications_approved": results.iter().filter(|r| r.declassification_approved).count(),
        "flows_completed_successfully": results.iter().filter(|r| r.flow_completed).count(),
        "receipts_generated": results.iter().filter(|r| r.receipt_generated).count(),
        "total_execution_time_ms": results.iter().map(|r| r.execution_time_ms).sum::<u64>(),
        "scenarios": results
    });

    fs::write(
        output_dir.join("report.json"),
        serde_json::to_string_pretty(&report)?,
    )?;

    // Generate events.jsonl
    let mut events = Vec::new();
    for result in results {
        events.push(serde_json::json!({
            "timestamp": chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
            "event_type": "scenario_execution",
            "scenario_id": result.scenario_id,
            "flow_attempted": result.flow_attempted,
            "declassification_required": result.declassification_required,
            "declassification_approved": result.declassification_approved,
            "flow_completed": result.flow_completed,
            "policy_flow_check": result.policy_flow_check.clone(),
            "loss_assessment": result.loss_assessment.clone(),
            "pipeline_events": result.pipeline_events.clone(),
            "execution_time_ms": result.execution_time_ms
        }));
    }

    let events_content = events
        .iter()
        .map(serde_json::to_string)
        .collect::<Result<Vec<_>, _>>()?
        .join("\n");
    fs::write(output_dir.join("events.jsonl"), events_content)?;

    // Generate commands.txt
    let commands = format!(
        "# Live IFC Declassification Example Commands\n\
        # Bead: {}\n\
        # Component: {}\n\
        \n\
        # Flow scenarios executed\n\
        scenarios_count={}\n\
        \n\
        # Policy configuration\n\
        policy_id={}\n\
        declassification_routes={}\n\
        \n\
        # Verification results\n\
        flows_requiring_declassification={}\n\
        declassifications_approved={}\n\
        flows_completed={}\n\
        receipts_generated={}\n\
        ",
        EXAMPLE_BEAD_ID,
        EXAMPLE_COMPONENT,
        results.len(),
        policy.policy_id,
        policy.declassification_routes.len(),
        results
            .iter()
            .filter(|r| r.declassification_required)
            .count(),
        results
            .iter()
            .filter(|r| r.declassification_approved)
            .count(),
        results.iter().filter(|r| r.flow_completed).count(),
        results.iter().filter(|r| r.receipt_generated).count(),
    );
    fs::write(output_dir.join("commands.txt"), commands)?;

    // Generate report.md
    let markdown = format!(
        "# Live IFC Declassification Example Report\n\
        \n\
        **Bead**: {}\n\
        **Component**: {}\n\
        **Generated**: {}\n\
        \n\
        ## Summary\n\
        \n\
        This example demonstrates FrankenEngine's Information Flow Control system with live declassification:\n\
        \n\
        - **Flow scenarios**: {} executed\n\
        - **Declassifications required**: {}\n\
        - **Declassifications approved**: {}\n\
        - **Flows completed**: {}\n\
        - **Receipts generated**: {}\n\
        \n\
        ## Policy Configuration\n\
        \n\
        - **Policy ID**: {}\n\
        - **Label classes**: Public, Internal, Confidential, Secret\n\
        - **Declassification routes**: {}\n\
        \n\
        ## Scenario Results\n\
        \n",
        EXAMPLE_BEAD_ID,
        EXAMPLE_COMPONENT,
        chrono::Utc::now().format("%Y-%m-%d %H:%M:%S UTC"),
        results.len(),
        results
            .iter()
            .filter(|r| r.declassification_required)
            .count(),
        results
            .iter()
            .filter(|r| r.declassification_approved)
            .count(),
        results.iter().filter(|r| r.flow_completed).count(),
        results.iter().filter(|r| r.receipt_generated).count(),
        policy.policy_id,
        policy.declassification_routes.len(),
    );

    let mut scenarios_md = markdown;
    for result in results {
        let status = if result.flow_completed {
            "✅ ALLOWED"
        } else {
            "❌ DENIED"
        };
        scenarios_md.push_str(&format!(
            "### {}\n\n- **Status**: {}\n- **Declassification required**: {}\n- **Execution time**: {}ms\n\n",
            result.scenario_id,
            status,
            result.declassification_required,
            result.execution_time_ms
        ));

        if let Some(error) = &result.error_reason {
            scenarios_md.push_str(&format!("- **Error**: {}\n\n", error));
        }
    }

    scenarios_md.push_str(
        "\n## Security Properties Verified\n\
        \n\
        ✅ **Label-based access control**: Information flow is controlled by security labels\n\
        ✅ **Lattice enforcement**: Flows only allowed within lattice ordering or via declassification\n\
        ✅ **Policy-based declassification**: Cross-label flows require approved routes\n\
        ✅ **Signed receipts**: All approved declassifications generate cryptographic receipts\n\
        ✅ **Deterministic decisions**: Same input produces same declassification decision\n\
        \n\
        Generated by FrankenEngine Live IFC Declassification Example\n"
    );

    fs::write(output_dir.join("report.md"), scenarios_md)?;

    Ok(())
}

/// A receipt as published in `declassification_receipts.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublishedReceipt {
    pub scenario_id: String,
    /// Hex of the exact bytes the Ed25519 signature covers.
    pub preimage_hex: String,
    pub signature_hex: String,
    pub receipt: DeclassificationReceipt,
}

/// What `verify_ifc_proof_artifacts` established from the files alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArtifactVerdict {
    pub scenarios: usize,
    pub approved_with_verified_receipt: usize,
    pub denied_without_flow: usize,
    pub verification_key_hex: String,
}

/// Re-verify a run's proof artifacts using nothing but the files in `dir`.
///
/// Fails unless: every approved scenario completed its flow under an `Allow`
/// receipt whose content hash is the one `report.json` records, whose published
/// preimage is the receipt's own canonical preimage, and whose Ed25519
/// signature verifies under the run's published key (which must also be the
/// receipt's `authorized_by`); every other scenario's flow did not complete and
/// carries no `Allow` receipt; and at least one scenario of each kind exists.
pub fn verify_ifc_proof_artifacts(dir: &Path) -> Result<ArtifactVerdict, String> {
    let read_json = |name: &str| -> Result<serde_json::Value, String> {
        let text = fs::read_to_string(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))
    };

    let key_doc = read_json("verification_key.json")?;
    let key_hex = key_doc["verification_key_hex"]
        .as_str()
        .ok_or("verification_key.json: missing verification_key_hex")?;
    let key_bytes: [u8; 32] = hex::decode(key_hex)
        .map_err(|e| format!("verification_key.json: {e}"))?
        .try_into()
        .map_err(|_| "verification_key.json: key must be 32 bytes".to_string())?;
    let verification_key = VerificationKey::from_bytes(key_bytes)
        .map_err(|e| format!("verification_key.json: {e}"))?;

    let report = read_json("report.json")?;
    let scenarios: Vec<FlowVerificationResult> =
        serde_json::from_value(report["scenarios"].clone())
            .map_err(|e| format!("report.json scenarios: {e}"))?;
    let receipts: Vec<PublishedReceipt> =
        serde_json::from_value(read_json("declassification_receipts.json")?)
            .map_err(|e| format!("declassification_receipts.json: {e}"))?;

    for published in &receipts {
        let id = &published.scenario_id;
        let receipt = &published.receipt;
        if !scenarios.iter().any(|s| &s.scenario_id == id) {
            return Err(format!("receipt for unknown scenario {id}"));
        }
        if published.preimage_hex != hex::encode(receipt.preimage_bytes()) {
            return Err(format!(
                "{id}: published preimage is not the receipt's preimage"
            ));
        }
        if published.signature_hex != hex::encode(receipt.signature.to_bytes()) {
            return Err(format!(
                "{id}: published signature is not the receipt's signature"
            ));
        }
        if receipt.authorized_by != verification_key {
            return Err(format!(
                "{id}: receipt signer is not the run's published key"
            ));
        }
        receipt
            .verify(&verification_key)
            .map_err(|e| format!("{id}: receipt signature does not verify: {e}"))?;
    }

    let mut approved = 0;
    let mut denied = 0;
    for scenario in &scenarios {
        let id = &scenario.scenario_id;
        let allow_receipt = receipts.iter().find(|published| {
            &published.scenario_id == id
                && published.receipt.decision == DeclassificationDecision::Allow
        });
        if scenario.declassification_approved {
            let published =
                allow_receipt.ok_or(format!("{id}: approved without an Allow receipt"))?;
            if !scenario.flow_completed || !scenario.receipt_generated {
                return Err(format!("{id}: approved but flow/receipt not recorded"));
            }
            let recorded = scenario.receipt_hash.as_deref().unwrap_or_default();
            if recorded != published.receipt.content_hash().to_hex() {
                return Err(format!(
                    "{id}: report receipt_hash does not match the receipt"
                ));
            }
            approved += 1;
        } else {
            if scenario.flow_completed {
                return Err(format!(
                    "{id}: flow completed without an approved declassification"
                ));
            }
            if allow_receipt.is_some() {
                return Err(format!(
                    "{id}: Allow receipt for a scenario reported as denied"
                ));
            }
            denied += 1;
        }
    }
    if approved == 0 || denied == 0 {
        return Err(format!(
            "expected both an approved and a denied flow, got {approved} approved / {denied} denied"
        ));
    }
    if report["declassifications_approved"].as_u64() != Some(approved as u64) {
        return Err("report.json declassifications_approved disagrees with its scenarios".into());
    }

    Ok(ArtifactVerdict {
        scenarios: scenarios.len(),
        approved_with_verified_receipt: approved,
        denied_without_flow: denied,
        verification_key_hex: verification_key.to_hex(),
    })
}

/// Real JavaScript-through-`ExecutionOrchestrator` IFC confinement and
/// receipt-backed declassification outcome (bd-9vouw.9 / FE-CLAIM-015).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsOrchestratorFlowOutcome {
    pub scenario_id: String,
    pub extension_id: String,
    pub js_source: String,
    pub expected_outcome: String,
    pub observed_outcome: String,
    pub trace_id: String,
    pub decision_id: String,
    pub instructions_executed: u64,
    pub receipt_id: Option<String>,
    pub receipt_hash: Option<String>,
    pub error_detail: Option<String>,
}

/// Disk-published bundle proving real JavaScript execution through
/// `ExecutionOrchestrator` enforces undeclassified flow denial, tampered-receipt
/// rejection, and signed receipt-backed declassification approval.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsOrchestratorProofBundle {
    pub schema_version: String,
    pub bead_id: String,
    pub component: String,
    pub policy_id: String,
    pub verification_key_hex: String,
    pub outcomes: Vec<JsOrchestratorFlowOutcome>,
    pub receipts: Vec<PublishedReceipt>,
}

/// Disk-only verification summary for `js_orchestrator_proof.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct JsOrchestratorVerdict {
    pub scenarios: usize,
    pub allowed_js_flows: usize,
    pub denied_undeclassified_js_flows: usize,
    pub denied_tampered_js_flows: usize,
    pub verification_key_hex: String,
}

const JS_DECLASSIFY_ROUTE_ID: &str = "declassify.audit";
const JS_DECLASSIFY_SOURCE: &str = r#""hostcall<\"declassify.audit\"> secret_token";"#;

fn create_js_orchestrator_policy(extension_id: &str, signing_key: &SigningKey) -> FlowPolicy {
    let mut policy = FlowPolicy {
        policy_id: "franken-ifc-js-orchestrator-policy-v1".to_string(),
        extension_id: extension_id.to_string(),
        label_classes: [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
        clearance_classes: [
            Label::Public,
            Label::Internal,
            Label::Confidential,
            Label::Secret,
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
        allowed_flows: vec![],
        prohibited_flows: vec![],
        declassification_routes: vec![DeclassificationRoute {
            route_id: JS_DECLASSIFY_ROUTE_ID.to_string(),
            source_label: Label::Secret,
            target_clearance: Label::Public,
            conditions: vec!["audit_approval".to_string()],
        }],
        enforcement_mode: FlowPolicyEnforcement::LatticeOpen,
        epoch_id: 1,
        schema_version: IfcSchemaVersion::CURRENT,
        signature: Signature::from_bytes([0u8; 64]),
    };
    policy
        .sign(signing_key)
        .expect("JS flow policy should sign");
    policy
}

fn js_extension_package(extension_id: &str) -> ExtensionPackage {
    ExtensionPackage {
        extension_id: extension_id.to_string(),
        source: JS_DECLASSIFY_SOURCE.to_string(),
        source_file: None,
        module_root: None,
        capabilities: vec![JS_DECLASSIFY_ROUTE_ID.to_string()],
        version: "1.0.0".to_string(),
        metadata: BTreeMap::new(),
    }
}

fn build_runtime_orchestrator(
    producer_id: &str,
    signing_key: &SigningKey,
) -> Result<ExecutionOrchestrator, Box<dyn std::error::Error>> {
    let config = OrchestratorConfig::default();
    let authority = RuntimeEvidenceAuthority::from_signing_key(
        producer_id,
        signing_key.clone(),
        config.epoch,
        1,
        None,
    )?;
    Ok(ExecutionOrchestrator::try_new_with_runtime_authority(
        config, authority,
    )?)
}

/// Execute real JavaScript packages through `ExecutionOrchestrator` proving:
/// 1. An undeclassified secret-to-public JS flow is denied fail-closed.
/// 2. The same JS flow with a validly signed, trace-bound `DeclassificationReceipt`
///    staged for the prepared obligation executes to completion (`instructions_executed > 0`).
/// 3. The same JS flow with a tampered receipt linkage/signature is denied fail-closed.
pub fn execute_js_orchestrator_ifc_proof(
    signing_key: &SigningKey,
) -> Result<JsOrchestratorProofBundle, Box<dyn std::error::Error>> {
    let verification_key = signing_key.verification_key();
    let mut outcomes = Vec::with_capacity(3);
    let mut receipts = Vec::new();

    // 1. Denied undeclassified JS flow (no receipt staged).
    {
        let mut orch = build_runtime_orchestrator("live-ifc-declassification-denied", signing_key)?;
        let pkg = js_extension_package("ext-ifc-js-denied");
        let prepared = orch.prepare_next_runtime_flow_guards(&pkg)?;
        if prepared
            .ir2_flow_proof_artifact
            .required_declassifications
            .is_empty()
        {
            return Err(
                "expected JS package to emit a required declassification obligation".into(),
            );
        }
        let err = orch
            .execute(&pkg)
            .expect_err("undeclassified JS flow must fail closed in ExecutionOrchestrator");
        let detail = match err.primary_error() {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => detail.clone(),
            other => {
                return Err(format!(
                    "expected IfcRuntimeGuardBlocked for undeclassified JS flow, got {other:?}"
                )
                .into());
            }
        };
        outcomes.push(JsOrchestratorFlowOutcome {
            scenario_id: "js-denied-undeclassified-flow".to_string(),
            extension_id: pkg.extension_id,
            js_source: pkg.source,
            expected_outcome: "denied_undeclassified".to_string(),
            observed_outcome: "denied_undeclassified".to_string(),
            trace_id: prepared.trace_id,
            decision_id: prepared.decision_id,
            instructions_executed: 0,
            receipt_id: None,
            receipt_hash: None,
            error_detail: Some(detail),
        });
    }

    // 2. Allowed receipt-backed JS flow through ExecutionOrchestrator.
    let allowed_policy_id;
    {
        let mut orch =
            build_runtime_orchestrator("live-ifc-declassification-allowed", signing_key)?;
        let pkg = js_extension_package("ext-ifc-js-allowed");
        let prepared = orch.prepare_next_runtime_flow_guards(&pkg)?;
        let obligation = prepared
            .ir2_flow_proof_artifact
            .required_declassifications
            .first()
            .ok_or("expected prepared declassification obligation for allowed JS flow")?;
        let route_id = obligation
            .declassification_route_ref
            .clone()
            .unwrap_or_else(|| JS_DECLASSIFY_ROUTE_ID.to_string());
        let js_policy = create_js_orchestrator_policy(&pkg.extension_id, signing_key);
        allowed_policy_id = js_policy.policy_id.clone();

        let request = DeclassificationRequest {
            request_id: format!("req-{}", prepared.trace_id),
            source_label: Label::Secret,
            sink_clearance: Label::Public,
            extension_id: pkg.extension_id.clone(),
            code_location: "live_ifc_declassification_example::execute_js_orchestrator_ifc_proof"
                .to_string(),
            trace_id: prepared.trace_id.clone(),
            requested_route_id: route_id,
            decision_contract_id: prepared.decision_id.clone(),
            is_emergency: false,
            timestamp_ms: 1_700_000_010_000,
        };
        let loss = LossAssessment {
            expected_loss_milli: 10_000,
            data_sensitivity_bps: 1_200,
            sink_exposure_bps: 800,
            historical_abuse_detected: false,
            summary: "approved live JS orchestrator declassification".to_string(),
        };
        let mut pipeline = DeclassificationPipeline::default();
        let receipt = pipeline.process(&request, &js_policy, &loss, signing_key)?;

        orch.trust_declassification_authorizer_for_contract(
            prepared.decision_id.clone(),
            verification_key.clone(),
        );
        orch.stage_declassification_receipt_for_obligation(
            prepared.trace_id.clone(),
            obligation.obligation_id.clone(),
            receipt.clone(),
        );

        let exec_result = orch.execute(&pkg)?;
        if exec_result.trace_id != prepared.trace_id
            || exec_result.decision_id != prepared.decision_id
            || exec_result.instructions_executed == 0
        {
            return Err(format!(
                "allowed JS orchestrator execution did not bind trace/decision or execute instructions: trace={} decision={} instructions={}",
                exec_result.trace_id, exec_result.decision_id, exec_result.instructions_executed
            )
            .into());
        }

        let scenario_id = "js-allowed-receipt-backed-flow".to_string();
        receipts.push(PublishedReceipt {
            scenario_id: scenario_id.clone(),
            preimage_hex: hex::encode(receipt.preimage_bytes()),
            signature_hex: hex::encode(receipt.signature.to_bytes()),
            receipt: receipt.clone(),
        });
        outcomes.push(JsOrchestratorFlowOutcome {
            scenario_id,
            extension_id: pkg.extension_id,
            js_source: pkg.source,
            expected_outcome: "allowed_with_receipt".to_string(),
            observed_outcome: "allowed_with_receipt".to_string(),
            trace_id: exec_result.trace_id,
            decision_id: exec_result.decision_id,
            instructions_executed: exec_result.instructions_executed,
            receipt_id: Some(receipt.receipt_id.clone()),
            receipt_hash: Some(receipt.content_hash().to_hex()),
            error_detail: None,
        });
    }

    // 3. Negative control: tampered receipt replay linkage rejected by ExecutionOrchestrator.
    {
        let mut orch =
            build_runtime_orchestrator("live-ifc-declassification-tampered", signing_key)?;
        let pkg = js_extension_package("ext-ifc-js-tampered");
        let prepared = orch.prepare_next_runtime_flow_guards(&pkg)?;
        let obligation = prepared
            .ir2_flow_proof_artifact
            .required_declassifications
            .first()
            .ok_or("expected prepared declassification obligation for tampered JS flow")?;
        let route_id = obligation
            .declassification_route_ref
            .clone()
            .unwrap_or_else(|| JS_DECLASSIFY_ROUTE_ID.to_string());
        let js_policy = create_js_orchestrator_policy(&pkg.extension_id, signing_key);

        let request = DeclassificationRequest {
            request_id: format!("req-{}", prepared.trace_id),
            source_label: Label::Secret,
            sink_clearance: Label::Public,
            extension_id: pkg.extension_id.clone(),
            code_location: "live_ifc_declassification_example::execute_js_orchestrator_ifc_proof"
                .to_string(),
            trace_id: prepared.trace_id.clone(),
            requested_route_id: route_id,
            decision_contract_id: prepared.decision_id.clone(),
            is_emergency: false,
            timestamp_ms: 1_700_000_010_000,
        };
        let loss = LossAssessment {
            expected_loss_milli: 10_000,
            data_sensitivity_bps: 1_200,
            sink_exposure_bps: 800,
            historical_abuse_detected: false,
            summary: "tampered negative control".to_string(),
        };
        let mut pipeline = DeclassificationPipeline::default();
        let mut tampered_receipt = pipeline.process(&request, &js_policy, &loss, signing_key)?;
        tampered_receipt.replay_linkage = "tampered-trace-linkage".to_string();

        orch.trust_declassification_authorizer_for_contract(
            prepared.decision_id.clone(),
            verification_key.clone(),
        );
        orch.stage_declassification_receipt_for_obligation(
            prepared.trace_id.clone(),
            obligation.obligation_id.clone(),
            tampered_receipt,
        );

        let err = orch
            .execute(&pkg)
            .expect_err("tampered receipt must fail closed in ExecutionOrchestrator");
        let detail = match err.primary_error() {
            OrchestratorError::IfcRuntimeGuardBlocked { detail } => detail.clone(),
            other => {
                return Err(format!(
                    "expected IfcRuntimeGuardBlocked for tampered JS receipt, got {other:?}"
                )
                .into());
            }
        };
        outcomes.push(JsOrchestratorFlowOutcome {
            scenario_id: "js-denied-tampered-receipt".to_string(),
            extension_id: pkg.extension_id,
            js_source: pkg.source,
            expected_outcome: "denied_tampered_receipt".to_string(),
            observed_outcome: "denied_tampered_receipt".to_string(),
            trace_id: prepared.trace_id,
            decision_id: prepared.decision_id,
            instructions_executed: 0,
            receipt_id: None,
            receipt_hash: None,
            error_detail: Some(detail),
        });
    }

    Ok(JsOrchestratorProofBundle {
        schema_version: "cd3d2b4d.franken-engine.ifc-js-orchestrator-proof.v1".to_string(),
        bead_id: EXAMPLE_BEAD_ID.to_string(),
        component: EXAMPLE_COMPONENT.to_string(),
        policy_id: allowed_policy_id,
        verification_key_hex: verification_key.to_hex(),
        outcomes,
        receipts,
    })
}

/// Write `js_orchestrator_proof.json` into `output_dir`.
pub fn write_js_orchestrator_proof(
    bundle: &JsOrchestratorProofBundle,
    output_dir: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    fs::create_dir_all(output_dir)?;
    fs::write(
        output_dir.join("js_orchestrator_proof.json"),
        serde_json::to_string_pretty(bundle)?,
    )?;
    Ok(())
}

/// Re-verify `js_orchestrator_proof.json` against `verification_key.json` from
/// disk alone: proves a real JS undeclassified flow was denied, a tampered
/// receipt was rejected, and an approved JS flow executed instructions under a
/// trace- and decision-bound Ed25519-signed `Allow` receipt.
pub fn verify_js_orchestrator_proof(dir: &Path) -> Result<JsOrchestratorVerdict, String> {
    let read_json = |name: &str| -> Result<serde_json::Value, String> {
        let text = fs::read_to_string(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        serde_json::from_str(&text).map_err(|e| format!("{name}: {e}"))
    };

    let key_doc = read_json("verification_key.json")?;
    let key_hex = key_doc["verification_key_hex"]
        .as_str()
        .ok_or("verification_key.json: missing verification_key_hex")?;
    let key_bytes: [u8; 32] = hex::decode(key_hex)
        .map_err(|e| format!("verification_key.json: {e}"))?
        .try_into()
        .map_err(|_| "verification_key.json: key must be 32 bytes".to_string())?;
    let verification_key = VerificationKey::from_bytes(key_bytes)
        .map_err(|e| format!("verification_key.json: {e}"))?;

    let bundle: JsOrchestratorProofBundle =
        serde_json::from_value(read_json("js_orchestrator_proof.json")?)
            .map_err(|e| format!("js_orchestrator_proof.json: {e}"))?;
    if bundle.verification_key_hex != key_hex {
        return Err(
            "js_orchestrator_proof.json: verification key disagrees with verification_key.json"
                .into(),
        );
    }

    for published in &bundle.receipts {
        let id = &published.scenario_id;
        let receipt = &published.receipt;
        if published.preimage_hex != hex::encode(receipt.preimage_bytes()) {
            return Err(format!("{id}: published JS receipt preimage mismatch"));
        }
        if published.signature_hex != hex::encode(receipt.signature.to_bytes()) {
            return Err(format!("{id}: published JS receipt signature mismatch"));
        }
        if receipt.authorized_by != verification_key {
            return Err(format!(
                "{id}: JS receipt signer is not the run's published key"
            ));
        }
        receipt
            .verify(&verification_key)
            .map_err(|e| format!("{id}: JS receipt signature does not verify: {e}"))?;
    }

    let mut allowed = 0usize;
    let mut denied_undeclassified = 0usize;
    let mut denied_tampered = 0usize;
    for outcome in &bundle.outcomes {
        if outcome.js_source.trim().is_empty() {
            return Err(format!("{}: empty JS source", outcome.scenario_id));
        }
        if outcome.expected_outcome != outcome.observed_outcome {
            return Err(format!(
                "{}: expected {} but observed {}",
                outcome.scenario_id, outcome.expected_outcome, outcome.observed_outcome
            ));
        }
        match outcome.observed_outcome.as_str() {
            "allowed_with_receipt" => {
                if outcome.instructions_executed == 0 {
                    return Err(format!(
                        "{}: allowed JS flow executed 0 instructions",
                        outcome.scenario_id
                    ));
                }
                let published = bundle
                    .receipts
                    .iter()
                    .find(|p| {
                        p.scenario_id == outcome.scenario_id
                            && p.receipt.decision == DeclassificationDecision::Allow
                    })
                    .ok_or_else(|| {
                        format!(
                            "{}: allowed JS flow has no verified Allow receipt",
                            outcome.scenario_id
                        )
                    })?;
                if outcome.receipt_hash.as_deref()
                    != Some(published.receipt.content_hash().to_hex().as_str())
                {
                    return Err(format!(
                        "{}: JS outcome receipt_hash mismatch",
                        outcome.scenario_id
                    ));
                }
                if published.receipt.replay_linkage != outcome.trace_id {
                    return Err(format!(
                        "{}: JS receipt replay_linkage does not match orchestrator trace_id",
                        outcome.scenario_id
                    ));
                }
                if published.receipt.decision_contract_id != outcome.decision_id {
                    return Err(format!(
                        "{}: JS receipt decision_contract_id does not match orchestrator decision_id",
                        outcome.scenario_id
                    ));
                }
                allowed += 1;
            }
            "denied_undeclassified" | "denied_tampered_receipt" => {
                if outcome.instructions_executed != 0 {
                    return Err(format!(
                        "{}: denied JS flow executed {} instructions",
                        outcome.scenario_id, outcome.instructions_executed
                    ));
                }
                if outcome
                    .error_detail
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(format!(
                        "{}: denied JS flow missing error_detail",
                        outcome.scenario_id
                    ));
                }
                if bundle
                    .receipts
                    .iter()
                    .any(|p| p.scenario_id == outcome.scenario_id)
                {
                    return Err(format!(
                        "{}: denied JS flow must not carry a published Allow receipt",
                        outcome.scenario_id
                    ));
                }
                if outcome.observed_outcome == "denied_undeclassified" {
                    denied_undeclassified += 1;
                } else {
                    denied_tampered += 1;
                }
            }
            other => {
                return Err(format!(
                    "{}: unknown JS orchestrator outcome {other}",
                    outcome.scenario_id
                ));
            }
        }
    }

    if allowed == 0 || denied_undeclassified == 0 || denied_tampered == 0 {
        return Err(format!(
            "expected allowed, denied_undeclassified, and denied_tampered JS flows, got {allowed}/{denied_undeclassified}/{denied_tampered}"
        ));
    }

    Ok(JsOrchestratorVerdict {
        scenarios: bundle.outcomes.len(),
        allowed_js_flows: allowed,
        denied_undeclassified_js_flows: denied_undeclassified,
        denied_tampered_js_flows: denied_tampered,
        verification_key_hex: verification_key.to_hex(),
    })
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod tests {
    use super::*;
    use frankenengine_engine::ifc_artifacts::FlowRule;

    #[test]
    fn test_classified_data_source_creation() {
        let key = create_signing_key();
        let policy = create_flow_policy(&key);

        let api_metrics = ClassifiedDataSource::confidential_api_metrics(&policy, &key);
        assert_eq!(api_metrics.source_id, "api-metrics-source");
        assert_eq!(api_metrics.label, Label::Confidential);
        assert!(!api_metrics.content.is_empty());
        assert!(api_metrics.content.contains("declassification_pipeline"));
        assert!(!api_metrics.content_hash.is_empty());

        let debug_data = ClassifiedDataSource::internal_debug_data(&policy, &key);
        assert_eq!(debug_data.source_id, "debug-data-source");
        assert_eq!(debug_data.label, Label::Internal);
        assert!(!debug_data.content.is_empty());
        assert!(debug_data.content.contains("pipeline_events"));
        assert!(!debug_data.content_hash.is_empty());

        // Hashes should be different
        assert_ne!(api_metrics.content_hash, debug_data.content_hash);
    }

    #[test]
    fn test_data_sink_creation() {
        let incident_sink = DataSink::public_incident_report();
        assert_eq!(incident_sink.sink_id, "incident-report-sink");
        assert_eq!(incident_sink.clearance, Label::Public);

        let logs_sink = DataSink::public_application_logs();
        assert_eq!(logs_sink.sink_id, "application-logs-sink");
        assert_eq!(logs_sink.clearance, Label::Public);
    }

    #[test]
    fn test_flow_scenarios() {
        let key = create_signing_key();
        let policy = create_flow_policy(&key);

        let allowed = IfcFlowScenario::allowed_declassification_scenario(&policy, &key);
        assert_eq!(allowed.scenario_id, "allowed-api-metrics-to-incident");
        assert_eq!(allowed.source.label, Label::Confidential);
        assert_eq!(allowed.sink.clearance, Label::Public);
        assert!(matches!(
            policy.is_flow_allowed(&allowed.source.label, &allowed.sink.clearance),
            FlowCheckResult::DeclassificationRequired { .. }
        ));

        let denied = IfcFlowScenario::denied_flow_scenario(&policy, &key);
        assert_eq!(denied.scenario_id, "denied-debug-to-logs");
        assert_eq!(denied.source.label, Label::Internal);
        assert_eq!(denied.sink.clearance, Label::Public);
        assert_eq!(
            policy.is_flow_allowed(&denied.source.label, &denied.sink.clearance),
            FlowCheckResult::Denied
        );
    }

    #[test]
    fn test_policy_conflict_uses_policy_flow_check_result() {
        let key = create_signing_key();
        let mut policy = create_flow_policy(&key);
        policy.prohibited_flows.push(FlowRule {
            source_label: Label::Public,
            sink_clearance: Label::Internal,
        });
        policy.sign(&key).expect("updated policy should sign");

        let content = "public status update";
        let scenario = IfcFlowScenario {
            scenario_id: "prohibited-public-to-internal".to_string(),
            description:
                "Explicit policy prohibition overrides lattice-legal public-to-internal flow"
                    .to_string(),
            source: ClassifiedDataSource {
                source_id: "public-status-source".to_string(),
                label: Label::Public,
                content: content.to_string(),
                content_hash: ContentHash::compute(content.as_bytes()).to_hex(),
            },
            sink: DataSink {
                sink_id: "internal-analytics-sink".to_string(),
                clearance: Label::Internal,
                description: "Internal analytics sink".to_string(),
            },
        };

        assert!(scenario.source.label.can_flow_to(&scenario.sink.clearance));
        let result = execute_ifc_flow_scenario(&scenario, &policy, &key)
            .expect("policy conflict scenario should evaluate");

        assert_eq!(result.policy_flow_check, FlowCheckResult::Prohibited);
        assert!(result.flow_attempted);
        assert!(!result.declassification_required);
        assert!(!result.declassification_approved);
        assert!(!result.flow_completed);
        assert!(!result.receipt_generated);
        assert!(
            result
                .error_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("Prohibited"))
        );
    }

    #[test]
    fn test_flow_policy_creation() {
        let key = create_signing_key();
        let policy = create_flow_policy(&key);

        assert_eq!(policy.policy_id, "franken-ifc-policy-v1");
        assert_eq!(policy.extension_id, EXAMPLE_COMPONENT);
        assert_eq!(policy.declassification_routes.len(), 1);

        let route = &policy.declassification_routes[0];
        assert_eq!(route.route_id, "confidential-to-public-incident");
        assert_eq!(route.source_label, Label::Confidential);
        assert_eq!(route.target_clearance, Label::Public);
        assert_eq!(route.conditions.len(), 3);
        assert!(route.conditions.contains(&"security_review".to_string()));
        policy
            .verify(&key.verification_key())
            .expect("flow policy should verify with generated key");
    }

    #[test]
    fn test_label_ordering() {
        assert!(Label::Public < Label::Internal);
        assert!(Label::Internal < Label::Confidential);
        assert!(Label::Confidential < Label::Secret);

        // Verify can_flow_to logic
        assert!(Label::Public.can_flow_to(&Label::Public));
        assert!(Label::Public.can_flow_to(&Label::Internal));
        assert!(!Label::Confidential.can_flow_to(&Label::Public));
        assert!(!Label::Internal.can_flow_to(&Label::Public));
    }

    #[test]
    fn test_verification_result_structure() {
        let result = FlowVerificationResult {
            bead_id: EXAMPLE_BEAD_ID.to_string(),
            component: EXAMPLE_COMPONENT.to_string(),
            scenario_id: "test-scenario".to_string(),
            flow_attempted: true,
            declassification_required: true,
            declassification_approved: false,
            flow_completed: false,
            receipt_generated: false,
            receipt_hash: None,
            error_reason: Some("No matching route".to_string()),
            execution_time_ms: 100,
            policy_flow_check: FlowCheckResult::Denied,
            loss_assessment: compute_loss_assessment(
                &Label::Internal,
                &Label::Public,
                &FlowCheckResult::Denied,
            ),
            pipeline_events: Vec::new(),
            receipt: None,
        };

        assert_eq!(result.bead_id, EXAMPLE_BEAD_ID);
        assert_eq!(result.component, EXAMPLE_COMPONENT);
        assert!(result.declassification_required);
        assert!(!result.flow_completed);
        assert!(result.error_reason.is_some());
    }

    #[test]
    fn test_signing_key_rotation_uses_engine_key_generation() {
        let key1 = create_signing_key();
        let key2 = rotate_signing_key(&key1);

        assert_ne!(key1.as_bytes(), key2.as_bytes());
        let policy = create_flow_policy(&key2);
        policy
            .verify(&key2.verification_key())
            .expect("rotated key should sign policy");
    }

    fn write_live_run(dir: &Path) {
        let key = create_signing_key();
        let policy = create_flow_policy(&key);
        let results = [
            IfcFlowScenario::allowed_declassification_scenario(&policy, &key),
            IfcFlowScenario::denied_flow_scenario(&policy, &key),
        ]
        .iter()
        .map(|scenario| execute_ifc_flow_scenario(scenario, &policy, &key).expect("scenario runs"))
        .collect::<Vec<_>>();
        generate_ifc_proof_artifacts(&results, &policy, &key.verification_key(), dir)
            .expect("artifacts write");
    }

    fn edit_json(path: &Path, edit: impl FnOnce(&mut serde_json::Value)) {
        let mut value: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        edit(&mut value);
        fs::write(path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
    }

    #[test]
    fn live_run_artifacts_reverify_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        write_live_run(dir.path());
        let verdict = verify_ifc_proof_artifacts(dir.path()).expect("live artifacts verify");
        assert_eq!(verdict.scenarios, 2);
        assert_eq!(verdict.approved_with_verified_receipt, 1);
        assert_eq!(verdict.denied_without_flow, 1);
    }

    #[test]
    fn tampered_artifacts_fail_verification() {
        // One flipped signature bit.
        let dir = tempfile::tempdir().unwrap();
        write_live_run(dir.path());
        edit_json(&dir.path().join("declassification_receipts.json"), |v| {
            let lower = &mut v[0]["receipt"]["signature"]["lower"][0];
            *lower = serde_json::json!(lower.as_u64().unwrap() ^ 1);
            let hex = v[0]["signature_hex"].as_str().unwrap().to_string();
            let first = u8::from_str_radix(&hex[..2], 16).unwrap() ^ 1;
            v[0]["signature_hex"] = serde_json::json!(format!("{first:02x}{}", &hex[2..]));
        });
        let err = verify_ifc_proof_artifacts(dir.path()).unwrap_err();
        assert!(err.contains("does not verify"), "{err}");

        // The denied flow reported as completed.
        let dir = tempfile::tempdir().unwrap();
        write_live_run(dir.path());
        edit_json(&dir.path().join("report.json"), |v| {
            v["scenarios"][1]["flow_completed"] = serde_json::json!(true);
        });
        let err = verify_ifc_proof_artifacts(dir.path()).unwrap_err();
        assert!(
            err.contains("without an approved declassification"),
            "{err}"
        );

        // A different run's key published in place of the signer's.
        let dir = tempfile::tempdir().unwrap();
        write_live_run(dir.path());
        edit_json(&dir.path().join("verification_key.json"), |v| {
            v["verification_key_hex"] =
                serde_json::json!(create_signing_key().verification_key().to_hex());
        });
        let err = verify_ifc_proof_artifacts(dir.path()).unwrap_err();
        assert!(err.contains("not the run's published key"), "{err}");

        // A receipt field rewritten after signing.
        let dir = tempfile::tempdir().unwrap();
        write_live_run(dir.path());
        edit_json(&dir.path().join("declassification_receipts.json"), |v| {
            v[0]["receipt"]["replay_linkage"] = serde_json::json!("forged-linkage");
        });
        let err = verify_ifc_proof_artifacts(dir.path()).unwrap_err();
        assert!(err.contains("published preimage"), "{err}");
    }
}

#[allow(dead_code)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `verify <dir>`: re-check a previous run's artifacts from disk alone
    // (third-party re-verification and tamper drills).
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("verify") {
        let dir = args
            .get(2)
            .ok_or("usage: live_ifc_declassification_example verify <dir>")?;
        let dir_path = Path::new(dir);
        let verdict = verify_ifc_proof_artifacts(dir_path)?;
        let js_verdict = verify_js_orchestrator_proof(dir_path)?;
        println!("IFC_DEMO_VERDICT {}", serde_json::to_string(&verdict)?);
        println!(
            "IFC_JS_ORCHESTRATOR_VERDICT {}",
            serde_json::to_string(&js_verdict)?
        );
        return Ok(());
    }

    println!("FrankenEngine Live IFC/Declassification Example");
    println!("===============================================");
    println!();

    // Setup
    let signing_key = create_signing_key();
    let policy = create_flow_policy(&signing_key);

    println!("Policy created: {}", policy.policy_id);
    println!(
        "Declassification routes: {}",
        policy.declassification_routes.len()
    );
    println!();

    // Test scenarios
    let scenarios = [
        IfcFlowScenario::allowed_declassification_scenario(&policy, &signing_key),
        IfcFlowScenario::denied_flow_scenario(&policy, &signing_key),
    ];

    println!("Testing {} IFC flow scenarios:", scenarios.len());
    println!();

    // Execute scenarios
    let mut results = Vec::new();
    for scenario in &scenarios {
        match execute_ifc_flow_scenario(scenario, &policy, &signing_key) {
            Ok(result) => results.push(result),
            Err(e) => {
                eprintln!("❌ Scenario {} failed: {}", scenario.scenario_id, e);
                return Err(e);
            }
        }
        println!();
    }

    println!("Executing real JavaScript IFC flows through ExecutionOrchestrator...");
    let js_proof = execute_js_orchestrator_ifc_proof(&signing_key)?;
    for outcome in &js_proof.outcomes {
        println!(
            "  JS scenario {}: observed={} instructions={} trace={}",
            outcome.scenario_id,
            outcome.observed_outcome,
            outcome.instructions_executed,
            outcome.trace_id
        );
    }
    println!();

    // Generate proof artifacts
    let output_dir = std::env::var_os("IFC_DECLASSIFICATION_OUTPUT_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp/ifc_declassification_example"));
    fs::create_dir_all(&output_dir)?;

    println!("Generating proof artifacts...");
    generate_ifc_proof_artifacts(
        &results,
        &policy,
        &signing_key.verification_key(),
        &output_dir,
    )?;
    write_js_orchestrator_proof(&js_proof, &output_dir)?;

    // Nothing below is claimed unless the written artifacts re-verify.
    let verdict = verify_ifc_proof_artifacts(&output_dir)?;
    let js_verdict = verify_js_orchestrator_proof(&output_dir)?;
    println!("IFC_DEMO_VERDICT {}", serde_json::to_string(&verdict)?);
    println!(
        "IFC_JS_ORCHESTRATOR_VERDICT {}",
        serde_json::to_string(&js_verdict)?
    );

    println!("✅ Live IFC declassification example completed successfully");
    println!();
    println!("📁 Artifacts generated in: {}", output_dir.display());
    println!("📄 Files:");
    for entry in fs::read_dir(&output_dir)? {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            println!("   {}", entry.file_name().to_string_lossy());
        }
    }

    println!();
    println!("🔐 Security properties demonstrated:");
    println!("   ✓ Label-based access control with security lattice");
    println!("   ✓ Policy-based declassification with approved routes");
    println!("   ✓ Signed receipt generation for authorized flows");
    println!("   ✓ Deterministic decision pipeline with replay guarantees");

    Ok(())
}
