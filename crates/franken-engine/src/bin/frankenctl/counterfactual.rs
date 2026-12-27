//! What a recorded run would have come to under another loss table
//! (bd-rc-1212-ls9oh.11): `frankenctl replay counterfactual` and
//! `frankenctl verify counterfactual`.
//!
//! The recorded run is authenticated and replayed exactly first. Then its
//! program runs once more on the same recorded inputs, and only the loss table
//! differs. No host effect is performed, and nothing is contained: the answer
//! is a signed statement about a decision, not a decision.

use super::*;

use std::sync::{Mutex, PoisonError};

use frankenengine_engine::bayesian_posterior::Posterior;
use frankenengine_engine::execution_orchestrator::{
    containment_action_for_hook, guardplane_operation_label,
};
use frankenengine_engine::expected_loss_selector::ContainmentAction;
use frankenengine_engine::guardplane_adapter::{GuardplaneDecisionRecord, GuardplaneOperation};
use frankenengine_engine::ir_contract::ExecutionOutcome;

const SCHEMA_VERSION: &str = "franken-engine.counterfactual-decision.v1";
/// The first field of the signed bytes. No run report, replay input, approval
/// or receipt is signed under it, so none of them can be passed off as another.
const SIGNATURE_DOMAIN: &str = "franken-engine.frankenctl.counterfactual-decision.v1";
/// The exit code when the recording cannot answer the question.
const EXIT_UNKNOWN: i32 = 3;

// ---------------------------------------------------------------------------
// Recorded inputs
// ---------------------------------------------------------------------------

/// Host effects for a run that may leave its recording. It performs nothing.
#[derive(Debug)]
pub(super) struct RecordedIo {
    effects: Vec<(HostIoRequest, HostIoOutcome)>,
    provenance: HostIoExceptionProvenance,
    progress: Mutex<IoProgress>,
}

#[derive(Debug, Default)]
struct IoProgress {
    used: usize,
    /// The kind of the first request that the recording does not answer.
    unrecorded: Option<&'static str>,
}

impl RecordedIo {
    pub(super) fn new(
        effects: Vec<(HostIoRequest, HostIoOutcome)>,
        provenance: HostIoExceptionProvenance,
    ) -> Self {
        Self {
            effects,
            provenance,
            progress: Mutex::default(),
        }
    }

    fn progress(&self) -> std::sync::MutexGuard<'_, IoProgress> {
        self.progress.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn unrecorded(&self) -> Option<&'static str> {
        self.progress().unrecorded
    }
}

impl HostIoProvider for RecordedIo {
    fn name(&self) -> &str {
        "recorded-host-io"
    }

    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.provenance
    }

    fn perform(&self, request: &HostIoRequest, granted: &[HostIoCapability]) -> HostIoOutcome {
        DenyAllHostIo.perform(request, granted)
    }
}

impl HostIoRecorder for RecordedIo {
    fn filesystem_exception_provenance(&self) -> HostIoExceptionProvenance {
        self.provenance
    }

    fn begin_execution(&self) -> Result<(), HostIoError> {
        *self.progress() = IoProgress::default();
        Ok(())
    }

    fn replay(&self, request: &HostIoRequest) -> Option<HostIoOutcome> {
        let mut progress = self.progress();
        if progress.unrecorded.is_none()
            && let Some((recorded, outcome)) = self.effects.get(progress.used)
            && recorded == request
        {
            progress.used += 1;
            return Some(outcome.clone());
        }
        // What follows the first unanswered request is not evidence of
        // anything, so no later request is answered either.
        progress.unrecorded.get_or_insert(request.kind());
        Some(Err(HostIoError::Denied {
            reason: "the recording does not answer this request".to_string(),
        }))
    }

    fn record(&self, _request: &HostIoRequest, _outcome: &HostIoOutcome) {}

    fn finish_execution(&self) -> Result<Vec<(HostIoRequest, HostIoOutcome)>, HostIoError> {
        Ok(self.recorded_entries())
    }

    fn recorded_entries(&self) -> Vec<(HostIoRequest, HostIoOutcome)> {
        self.effects[..self.progress().used].to_vec()
    }
}

// ---------------------------------------------------------------------------
// One judged run
// ---------------------------------------------------------------------------

/// What one loss table made of a run.
#[derive(Debug, Clone)]
pub(super) struct JudgedRun {
    policy: LossMatrix,
    risk_model_hash: Option<String>,
    guard: Vec<GuardplaneDecisionRecord>,
    end: RunEnd,
    /// The risk the final action was chosen at. An error ends a run without a
    /// choice.
    posterior_at_end: Option<Posterior>,
    /// Whether the orchestrator kept an exact record of how the run ended.
    recorded: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunEnd {
    /// `completed`, `contained` (the guard stopped it), or the outcome that a
    /// failed run signs.
    outcome: String,
    action: String,
    expected_loss_millionths: i64,
    instructions_executed: u64,
    /// The decisions that the guard recorded. It only counts later routine
    /// operations, and no policy decides those differently.
    guard_decisions: usize,
    host_effects: usize,
}

impl JudgedRun {
    pub(super) fn completed(
        orchestrator: &ExecutionOrchestrator,
        result: &OrchestratorResult,
    ) -> Self {
        let guard = orchestrator.last_guardplane_decisions();
        let outcome = match result.ir4_witness.outcome {
            ExecutionOutcome::Completed => "completed",
            _ => "contained",
        };
        Self {
            policy: orchestrator.loss_matrix().clone(),
            risk_model_hash: risk_model_hash(orchestrator),
            end: RunEnd {
                outcome: outcome.to_string(),
                action: result.containment_action.to_string(),
                expected_loss_millionths: result.expected_loss_millionths,
                instructions_executed: result.instructions_executed,
                guard_decisions: guard.len(),
                host_effects: result.host_effect_transcript.len(),
            },
            guard,
            posterior_at_end: Some(result.posterior.clone()),
            recorded: true,
        }
    }

    pub(super) fn failed(orchestrator: &ExecutionOrchestrator, error: &OrchestratorError) -> Self {
        let guard = orchestrator.last_guardplane_decisions();
        let context = orchestrator.last_failed_execution_replay_context();
        let record = error
            .post_cell_failure()
            .and_then(|failure| failure.committed_evidence_chain.as_ref())
            .and_then(terminal_record);
        Self {
            policy: orchestrator.loss_matrix().clone(),
            risk_model_hash: risk_model_hash(orchestrator),
            end: RunEnd {
                outcome: record
                    .and_then(|record| record.metadata.get("outcome").cloned())
                    .unwrap_or_else(|| "failed".to_string()),
                action: record.map_or_else(
                    || "none".to_string(),
                    |record| record.chosen_action.action_name.clone(),
                ),
                expected_loss_millionths: 0,
                instructions_executed: context.map_or(0, |context| context.instructions_executed),
                guard_decisions: guard.len(),
                host_effects: context.map_or(0, |context| context.host_effect_transcript.len()),
            },
            guard,
            posterior_at_end: None,
            recorded: record.is_some() && context.is_some(),
        }
    }
}

fn risk_model_hash(orchestrator: &ExecutionOrchestrator) -> Option<String> {
    Some(orchestrator.risk_model_hash().ok()?.to_hex())
}

// ---------------------------------------------------------------------------
// The signed answer
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedCounterfactual {
    counterfactual: Counterfactual,
    signature: EvidenceSignatureEnvelope,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Counterfactual {
    schema_version: String,
    /// The build that judged the run again.
    engine: BuildIdentity,
    original: OriginalRun,
    inputs: BoundInputs,
    recorded_policy: Policy,
    alternative_policy: Policy,
    recorded: RunEnd,
    /// `None` if the recording cannot say how the run would have ended.
    alternative: Option<RunEnd>,
    first_difference: Option<Difference>,
    verdict: Verdict,
    reason: String,
    /// Always false. The alternative policy judged a replay and nothing else.
    enacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Verdict {
    /// Both policies make the same decisions.
    Same,
    Different,
    /// The run would have needed an input that was never recorded.
    Unknown,
}

/// The authenticated coordinates of the recorded run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OriginalRun {
    report_schema_version: String,
    trace_id: String,
    decision_id: String,
    extension_id: String,
    policy_id: String,
    policy_epoch: u64,
    evidence_ledger_id: String,
    evidence_chain_head: String,
    producer_id: String,
    producer_key_id: String,
    trust_snapshot_digest: String,
}

/// SHA-256 digests of what both runs were given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BoundInputs {
    /// The whole signed replay input: authority, limits, clock and all below.
    replay_input: String,
    source: String,
    ir3: String,
    risk_model: String,
    modules: String,
    module_count: usize,
    host_effects: String,
    host_effect_count: usize,
    randomness: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    loss_matrix: LossMatrix,
    hash: String,
    /// Whether more risk can never lead to a weaker action. The built-in tables
    /// have this property.
    monotone: bool,
}

impl Policy {
    fn of(loss_matrix: &LossMatrix) -> Self {
        Self {
            hash: loss_matrix.content_hash().to_hex(),
            monotone: loss_matrix.monotonicity_gap().is_none(),
            loss_matrix: loss_matrix.clone(),
        }
    }

    fn name(&self) -> &str {
        &self.loss_matrix.matrix_id
    }
}

/// The first decision that the two policies made differently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Difference {
    /// Position among the recorded decisions of the guard, or `None` for the
    /// final one.
    guard_decision: Option<usize>,
    operation: Option<String>,
    instructions_executed: u64,
    recorded_action: String,
    alternative_action: String,
    /// The weakest action that the fixed containment thresholds leave to any
    /// policy at this guard decision, whatever its losses say.
    threshold_action: Option<String>,
    /// The risk both policies saw.
    risk: Posterior,
    losses: Vec<ActionLoss>,
}

/// What an action was expected to cost under each policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionLoss {
    action: String,
    recorded_millionths: i64,
    alternative_millionths: i64,
}

fn action_losses(
    recorded: &LossMatrix,
    alternative: &LossMatrix,
    risk: &Posterior,
) -> Vec<ActionLoss> {
    ContainmentAction::ALL
        .into_iter()
        .map(|action| ActionLoss {
            action: action.to_string(),
            recorded_millionths: recorded.expected_loss(action, risk),
            alternative_millionths: alternative.expected_loss(action, risk),
        })
        .collect()
}

/// An operation without the program's own text, except for the name of the
/// capability it asked for.
fn operation_name(operation: &GuardplaneOperation) -> String {
    let kind = guardplane_operation_label(operation);
    match operation {
        GuardplaneOperation::Hostcall { capability, .. } => format!("{kind} {capability}"),
        _ => kind.to_string(),
    }
}

/// Find the first decision that differs. Up to there both runs must have made
/// the same observations, or something other than the policy changed.
fn first_difference(
    recorded: &JudgedRun,
    alternative: &JudgedRun,
) -> Result<Option<Difference>, String> {
    for (index, (was, would_be)) in recorded.guard.iter().zip(&alternative.guard).enumerate() {
        if was.hook_context != would_be.hook_context
            || was.operation != would_be.operation
            || was.posterior != would_be.posterior
        {
            return Err(format!(
                "the second run diverged before guard decision {index}, so the policy is not the only difference"
            ));
        }
        let recorded_action = containment_action_for_hook(&was.action);
        let alternative_action = containment_action_for_hook(&would_be.action);
        if recorded_action != alternative_action {
            return Ok(Some(Difference {
                guard_decision: Some(index),
                operation: Some(operation_name(&was.operation)),
                instructions_executed: was.hook_context.instruction_count,
                recorded_action: recorded_action.to_string(),
                alternative_action: alternative_action.to_string(),
                threshold_action: Some(was.threshold_action.to_string()),
                risk: was.posterior.clone(),
                losses: action_losses(&recorded.policy, &alternative.policy, &was.posterior),
            }));
        }
    }
    let same_run = recorded.guard.len() == alternative.guard.len()
        && recorded.end.outcome == alternative.end.outcome
        && recorded.end.instructions_executed == alternative.end.instructions_executed
        && recorded.end.host_effects == alternative.end.host_effects
        && recorded.posterior_at_end == alternative.posterior_at_end;
    if !same_run {
        return Err(
            "the runs differ although the guard decided alike, so the policy is not the only difference"
                .to_string(),
        );
    }
    if recorded.end.action == alternative.end.action {
        return Ok(None);
    }
    let risk = recorded
        .posterior_at_end
        .clone()
        .ok_or_else(|| "a failed run ended with two different actions".to_string())?;
    Ok(Some(Difference {
        guard_decision: None,
        operation: None,
        instructions_executed: recorded.end.instructions_executed,
        recorded_action: recorded.end.action.clone(),
        alternative_action: alternative.end.action.clone(),
        threshold_action: None,
        losses: action_losses(&recorded.policy, &alternative.policy, &risk),
        risk,
    }))
}

// ---------------------------------------------------------------------------
// Judging a recorded run again
// ---------------------------------------------------------------------------

/// The recorded run and what the caller trusts about it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedRunArgs {
    trace: PathBuf,
    trust: ReplayEvidenceTrustArgs,
    witness_trust: Option<WitnessTrustArgs>,
}

fn sha256(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_vec(value)
        .map(|bytes| ContentHash::compute(&bytes).to_hex())
        .map_err(|error| format!("failed to encode a bound input: {error}"))
}

/// Judge the recorded run by `policy`. Reads the report, the trust files and
/// the recorded modules, and changes nothing.
fn judge(args: &RecordedRunArgs, policy: &LossMatrix) -> Result<Counterfactual, String> {
    let replay = ReplayArgs {
        trace: args.trace.clone(),
        compare_trace: None,
        mode: ReplayMode::Strict,
        out: None,
        fleet_trace: None,
        evidence_trust: Some(args.trust.clone()),
        witness_trust: args.witness_trust.clone(),
        tui_snapshot: None,
    };
    let report = load_replayable_report(&replay)?;
    let not_again = |error: String| format!("the recorded run cannot be judged again: {error}");
    let ((replayed, recorded), mut original, inputs, mut prepared) = match &report {
        ReplayableReport::Run(report, summary) => {
            let first =
                replay_run_report(&replay, report, summary.as_deref()).map_err(not_again)?;
            let input = &report.replay_input;
            let root = load_pinned_capability_witness_trust(
                input.capability_witness.as_ref(),
                args.witness_trust.as_ref(),
                input.policy_epoch,
            )?;
            let prepared =
                prepare_run_replay(input, replay.mode, root, Some(policy), &mut Vec::new())?;
            let preimage = run_replay_input_preimage(
                &report.trace_id,
                &report.evidence_ledger_id,
                &report.evidence_chain_head,
                input,
            )?;
            let original = OriginalRun::of(
                &report.schema_version,
                &report.trace_id,
                &report.evidence_chain_artifact,
                (&input.extension_id, &input.policy_id, input.policy_epoch),
            )?;
            let inputs = BoundInputs {
                replay_input: ContentHash::compute(&preimage).to_hex(),
                source: ContentHash::compute(input.source.as_bytes()).to_hex(),
                ir3: input.ir3_hash.clone(),
                risk_model: String::new(),
                modules: sha256(&input.imported_module_hashes)?,
                module_count: input.imported_module_hashes.len(),
                host_effects: sha256(&input.host_effect_transcript)?,
                host_effect_count: input.host_effect_transcript.len(),
                randomness: sha256(&input.randomness_transcript)?,
            };
            (first, original, inputs, prepared)
        }
        ReplayableReport::Failed(report) => {
            let first = replay_failed_run_report(&replay, report).map_err(not_again)?;
            let (Some(input), Some(artifact)) = (
                report.replay_input.as_ref(),
                report.committed_evidence_chain.as_ref(),
            ) else {
                return Err("the failed run has no replayable record".to_string());
            };
            let execution = input.execution.as_ref().ok_or_else(|| {
                "this older report does not record the inputs of the failed run".to_string()
            })?;
            let root = load_pinned_capability_witness_trust(
                input.capability_witness.as_ref(),
                args.witness_trust.as_ref(),
                input.policy_epoch,
            )?;
            let prepared = prepare_failed_run_replay(input, root, Some(policy))?;
            let preimage = failed_run_replay_input_preimage(
                &report.trace_id,
                &report.evidence_ledger_id,
                &artifact.receipt.head_chain_hash,
                input,
            )?;
            let original = OriginalRun::of(
                &report.schema_version,
                &report.trace_id,
                artifact,
                (&input.extension_id, &input.policy_id, input.policy_epoch),
            )?;
            let inputs = BoundInputs {
                replay_input: ContentHash::compute(&preimage).to_hex(),
                source: ContentHash::compute(input.source.as_bytes()).to_hex(),
                ir3: execution.ir3_hash.to_hex(),
                risk_model: String::new(),
                modules: sha256(&(
                    &execution.imported_module_hashes,
                    &execution.delivered_modules,
                ))?,
                module_count: execution.imported_module_hashes.len(),
                host_effects: sha256(&execution.host_effect_transcript)?,
                host_effect_count: execution.host_effect_transcript.len(),
                randomness: sha256(&execution.randomness_transcript)?,
            };
            (first, original, inputs, prepared)
        }
    };
    if replayed.earlier_loss_table.is_some() {
        return Err(
            "the recorded run was judged by a loss table that this build no longer has".to_string(),
        );
    }
    original.trust_snapshot_digest = replayed
        .evidence_trust_snapshot_digest
        .ok_or_else(|| "the recorded run was not authenticated".to_string())?;

    let (execution, _) = prepared.execute()?;
    let alternative = match &execution {
        Ok(result) => JudgedRun::completed(&prepared.orchestrator, result),
        Err(error) => JudgedRun::failed(&prepared.orchestrator, error),
    };
    if recorded.risk_model_hash.is_none() || recorded.risk_model_hash != alternative.risk_model_hash
    {
        return Err("the two runs do not share one risk model".to_string());
    }
    let inputs = BoundInputs {
        risk_model: recorded.risk_model_hash.clone().unwrap_or_default(),
        ..inputs
    };
    let unrecorded = unrecorded_input(&prepared, &recorded);
    answer(original, inputs, &recorded, &alternative, unrecorded)
}

/// The first input that the alternative run needed and the recording lacks.
fn unrecorded_input(prepared: &PreparedReplay, recorded: &JudgedRun) -> Option<String> {
    if let Some(kind) = prepared.recorded_io.as_ref().and_then(|io| io.unrecorded()) {
        return Some(format!("a host effect ({kind})"));
    }
    if prepared.orchestrator.last_module_input_failure().is_some() {
        return Some("a module file".to_string());
    }
    // The end of the calls is an input too, but only a run that got there has
    // seen it.
    prepared
        .calls
        .as_ref()
        .filter(|calls| calls.asked_for_more() && recorded.end.outcome != "completed")
        .map(|_| "the next call".to_string())
}

/// State what the comparison shows. `Err` means that it shows nothing.
fn answer(
    original: OriginalRun,
    inputs: BoundInputs,
    recorded: &JudgedRun,
    alternative: &JudgedRun,
    unrecorded: Option<String>,
) -> Result<Counterfactual, String> {
    let difference = first_difference(recorded, alternative)?;
    let recorded_policy = Policy::of(&recorded.policy);
    let alternative_policy = Policy::of(&alternative.policy);
    let (was, would_be) = (recorded_policy.name(), alternative_policy.name());
    let (verdict, reason) = match (&difference, &unrecorded) {
        (None, Some(input)) => {
            return Err(format!(
                "the policies decided alike, but the second run needed {input} that was not recorded"
            ));
        }
        (None, None) => (
            Verdict::Same,
            format!(
                "`{would_be}` decides like `{was}`: the run ends as {} with action {}.{}",
                recorded.end.outcome,
                recorded.end.action,
                recorded
                    .guard
                    .iter()
                    .map(|decision| {
                        threshold_note(
                            &decision.threshold_action.to_string(),
                            &containment_action_for_hook(&decision.action).to_string(),
                        )
                    })
                    .find(|note| !note.is_empty())
                    .unwrap_or_default()
            ),
        ),
        (Some(difference), Some(input)) => (
            Verdict::Unknown,
            format!(
                "{} The program would then have needed {input}, which was not recorded, so how the run would have ended is unknown.",
                difference.describe(was, would_be)
            ),
        ),
        (Some(difference), None) => {
            if !alternative.recorded {
                return Err(
                    "the run under the alternative policy left no exact record of its end"
                        .to_string(),
                );
            }
            (
                Verdict::Different,
                format!(
                    "{} The run would have ended as {} with action {} instead of {} with action {}.",
                    difference.describe(was, would_be),
                    alternative.end.outcome,
                    alternative.end.action,
                    recorded.end.outcome,
                    recorded.end.action
                ),
            )
        }
    };
    Ok(Counterfactual {
        schema_version: SCHEMA_VERSION.to_string(),
        engine: build_identity(),
        original,
        inputs,
        recorded: recorded.end.clone(),
        alternative: unrecorded.is_none().then(|| alternative.end.clone()),
        first_difference: difference,
        verdict,
        reason,
        recorded_policy,
        alternative_policy,
        enacted: false,
    })
}

/// Say so if a fixed threshold, and not the losses, led to `action`.
fn threshold_note(threshold: &str, action: &str) -> String {
    if action == ContainmentAction::Allow.to_string() || threshold != action {
        return String::new();
    }
    format!(
        " A fixed containment threshold requires at least {threshold} at this risk, under any policy."
    )
}

impl Difference {
    fn describe(&self, was: &str, would_be: &str) -> String {
        let place = match (self.guard_decision, &self.operation) {
            (Some(index), Some(operation)) => format!(
                "At guard decision {index} ({operation}, after {} instructions)",
                self.instructions_executed
            ),
            _ => format!(
                "When the run ended after {} instructions",
                self.instructions_executed
            ),
        };
        let note = [&self.recorded_action, &self.alternative_action]
            .map(|action| threshold_note(self.threshold_action.as_deref().unwrap_or(""), action))
            .concat();
        format!(
            "{place}, `{was}` chose {} and `{would_be}` chooses {}.{note}",
            self.recorded_action, self.alternative_action
        )
    }
}

impl OriginalRun {
    fn of(
        report_schema_version: &str,
        trace_id: &str,
        artifact: &EvidenceChainArtifact,
        (extension_id, policy_id, policy_epoch): (&str, &str, u64),
    ) -> Result<Self, String> {
        let decision_id = artifact
            .entries
            .first()
            .map(|entry| entry.decision_id.clone())
            .ok_or_else(|| "the recorded run has no decision".to_string())?;
        let signer = artifact.receipt.signed_envelope();
        Ok(Self {
            report_schema_version: report_schema_version.to_string(),
            trace_id: trace_id.to_string(),
            decision_id,
            extension_id: extension_id.to_string(),
            policy_id: policy_id.to_string(),
            policy_epoch,
            evidence_ledger_id: artifact.receipt.ledger_id.clone(),
            evidence_chain_head: artifact.receipt.head_chain_hash.clone(),
            producer_id: signer.producer_id.clone(),
            producer_key_id: signer.key_provenance.key_id.clone(),
            trust_snapshot_digest: String::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CounterfactualArgs {
    run: RecordedRunArgs,
    policy: String,
    signer: RunEvidenceAuthorityArgs,
    out: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VerifyCounterfactualArgs {
    input: PathBuf,
    run: RecordedRunArgs,
    signer_trust: ReplayEvidenceTrustArgs,
    out: Option<PathBuf>,
}

/// `--flag value` pairs, each given at most once.
struct Flags<'a> {
    command: &'static str,
    values: BTreeMap<&'a str, String>,
}

impl<'a> Flags<'a> {
    fn parse(command: &'static str, args: &'a [String], own: &[&str]) -> Result<Self, String> {
        const SHARED: [&str; 9] = [
            "--trace",
            "--trust-snapshot",
            "--expected-trust-digest",
            "--witness-trust-root",
            "--expected-witness-trust-digest",
            "--witness-epoch",
            "--signer-trust-snapshot",
            "--expected-signer-trust-digest",
            "--out",
        ];
        let mut values = BTreeMap::new();
        let mut index = 0;
        while index < args.len() {
            let start = index;
            let flag = args[index].as_str();
            if !SHARED.contains(&flag) && !own.contains(&flag) {
                return Err(format!("unknown {command} flag `{flag}`"));
            }
            let value = next_arg(args, &mut index, flag)?;
            validate_execution_option(args, start, index)?;
            if values.insert(flag, value).is_some() {
                return Err(format!("{flag} may be specified only once"));
            }
            index += 1;
        }
        Ok(Self { command, values })
    }

    fn take(&mut self, flag: &str) -> Option<String> {
        self.values.remove(flag)
    }

    fn require(&mut self, flag: &str) -> Result<String, String> {
        self.take(flag)
            .ok_or_else(|| format!("{} requires {flag}", self.command))
    }

    fn recorded_run(&mut self) -> Result<RecordedRunArgs, String> {
        Ok(RecordedRunArgs {
            trace: self.require("--trace")?.into(),
            trust: ReplayEvidenceTrustArgs {
                snapshot: self.require("--trust-snapshot")?.into(),
                expected_digest: parse_expected_trust_digest(
                    &self.require("--expected-trust-digest")?,
                )?,
            },
            witness_trust: parse_witness_trust_args(
                self.take("--witness-trust-root").map(PathBuf::from),
                self.take("--expected-witness-trust-digest")
                    .map(|digest| parse_expected_trust_digest(&digest))
                    .transpose()?,
                self.take("--witness-epoch")
                    .map(|epoch| parse_positive_u64(&epoch, "--witness-epoch"))
                    .transpose()?,
            )?,
        })
    }

    /// The registry of the answer's signer. It is the recorded run's unless
    /// another one is named.
    fn signer_trust(&mut self, run: &RecordedRunArgs) -> Result<ReplayEvidenceTrustArgs, String> {
        match (
            self.take("--signer-trust-snapshot"),
            self.take("--expected-signer-trust-digest"),
        ) {
            (None, None) => Ok(run.trust.clone()),
            (Some(snapshot), Some(digest)) => Ok(ReplayEvidenceTrustArgs {
                snapshot: snapshot.into(),
                expected_digest: parse_expected_trust_digest(&digest)?,
            }),
            _ => Err(
                "--signer-trust-snapshot and --expected-signer-trust-digest must be supplied together"
                    .to_string(),
            ),
        }
    }
}

pub(super) fn parse_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReplayCounterfactual));
    }
    let mut flags = Flags::parse(
        "replay counterfactual",
        args,
        &["--policy", "--evidence-key-file", "--evidence-producer-id"],
    )?;
    let run = flags.recorded_run()?;
    Ok(CommandSpec::Counterfactual(Box::new(CounterfactualArgs {
        policy: flags.require("--policy")?,
        signer: RunEvidenceAuthorityArgs {
            key_file: flags.require("--evidence-key-file")?.into(),
            producer_id: flags.require("--evidence-producer-id")?,
            trust: flags.signer_trust(&run)?,
        },
        out: flags.take("--out").map(PathBuf::from),
        run,
    })))
}

pub(super) fn parse_verify_command(args: &[String]) -> Result<CommandSpec, String> {
    if args.is_empty() || has_help_flag(args) {
        return Ok(CommandSpec::HelpTopic(HelpTopic::ReplayCounterfactual));
    }
    let mut flags = Flags::parse("verify counterfactual", args, &["--input"])?;
    let run = flags.recorded_run()?;
    Ok(CommandSpec::VerifyCounterfactual(Box::new(
        VerifyCounterfactualArgs {
            input: flags.require("--input")?.into(),
            signer_trust: flags.signer_trust(&run)?,
            out: flags.take("--out").map(PathBuf::from),
            run,
        },
    )))
}

/// Read JSON that must hold exactly the fields of `T`, each once.
fn load_exact<T: Serialize + DeserializeOwned>(path: &Path) -> Result<T, String> {
    let AuthenticatedReplayJson(raw) = load_json_file(path)?;
    let parsed: T = serde_json::from_value(raw.clone())
        .map_err(|error| format!("failed to parse `{}`: {error}", path.display()))?;
    let used = serde_json::to_value(&parsed)
        .map_err(|error| format!("failed to re-encode `{}`: {error}", path.display()))?;
    if used != raw {
        return Err(format!(
            "`{}` has fields that this build does not read",
            path.display()
        ));
    }
    Ok(parsed)
}

fn built_in_policy(name: &str) -> Option<LossMatrix> {
    match name {
        "balanced" => Some(LossMatrix::balanced()),
        "conservative" => Some(LossMatrix::conservative()),
        "permissive" => Some(LossMatrix::permissive()),
        _ => None,
    }
}

fn load_policy(policy: &str) -> Result<LossMatrix, String> {
    let matrix = match built_in_policy(policy) {
        Some(matrix) => matrix,
        None => load_exact(Path::new(policy)).map_err(|error| {
            format!("--policy is not balanced, conservative or permissive, and as a file: {error}")
        })?,
    };
    if !matrix.has_valid_id() || !matrix.is_complete() {
        return Err(
            "the policy needs a matrix_id and one loss for every pair of the 6 actions and 4 risk states"
                .to_string(),
        );
    }
    Ok(matrix)
}

fn signed_bytes(counterfactual: &Counterfactual) -> Result<Vec<u8>, String> {
    serde_json::to_vec(&(SIGNATURE_DOMAIN, counterfactual))
        .map_err(|error| format!("failed to encode the counterfactual: {error}"))
}

fn check_output(out: Option<&Path>, inputs: &[(&str, &Path)]) -> Result<(), String> {
    out.map_or(Ok(()), |out| validate_separate_output("--out", out, inputs))
}

pub(super) fn execute(args: &CounterfactualArgs) -> Result<i32, String> {
    let mut inputs = args.run.files();
    inputs.push(("--evidence-key-file", &args.signer.key_file));
    inputs.push(("--signer-trust-snapshot", &args.signer.trust.snapshot));
    if built_in_policy(&args.policy).is_none() {
        inputs.push(("--policy", Path::new(&args.policy)));
    }
    check_output(args.out.as_deref(), &inputs)?;

    let policy = load_policy(&args.policy)?;
    let signer = load_configured_run_evidence_authority(&args.signer)?;
    let counterfactual = judge(&args.run, &policy)?;
    let signature = signer
        .authority
        .sign_detached(
            &signed_bytes(&counterfactual)?,
            signer.snapshot.current_epoch,
        )
        .map_err(|error| format!("failed to sign the counterfactual: {error}"))?;
    let unknown = counterfactual.verdict == Verdict::Unknown;
    let signed = SignedCounterfactual {
        counterfactual,
        signature,
    };
    if let Some(out) = &args.out {
        write_json_file(out, &signed)?;
    }
    print_json(&signed)?;
    Ok(if unknown { EXIT_UNKNOWN } else { 0 })
}

impl RecordedRunArgs {
    fn files(&self) -> Vec<(&str, &Path)> {
        let mut files = vec![
            ("--trace", self.trace.as_path()),
            ("--trust-snapshot", self.trust.snapshot.as_path()),
        ];
        if let Some(witness) = &self.witness_trust {
            files.push(("--witness-trust-root", &witness.root));
        }
        files
    }
}

#[derive(Debug, Serialize)]
struct CounterfactualVerification {
    schema_version: String,
    trace_id: String,
    signer_producer_id: String,
    signer_trust_snapshot_digest: String,
    original_trust_snapshot_digest: String,
    /// The answer was judged again here, from the recorded run.
    recomputed: bool,
    /// Whether this build is the one that gave the answer.
    same_engine_build: bool,
    verdict: Verdict,
    reason: String,
    enacted: bool,
}

pub(super) fn execute_verify(args: &VerifyCounterfactualArgs) -> Result<i32, String> {
    let mut inputs = args.run.files();
    inputs.push(("--input", &args.input));
    inputs.push(("--signer-trust-snapshot", &args.signer_trust.snapshot));
    check_output(args.out.as_deref(), &inputs)?;

    let verification = verify(args)?;
    if let Some(out) = &args.out {
        write_json_file(out, &verification)?;
    }
    print_json(&verification)?;
    Ok(0)
}

/// Check the signature under the pinned registry, then give the answer again
/// and compare. The program runs only after its signature has been accepted.
fn verify(args: &VerifyCounterfactualArgs) -> Result<CounterfactualVerification, String> {
    let signed: SignedCounterfactual = load_exact(&args.input)?;
    let claimed = &signed.counterfactual;
    if claimed.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported counterfactual schema `{}`",
            claimed.schema_version
        ));
    }
    let (snapshot, signer_digest) = load_pinned_runtime_snapshot(&args.signer_trust)?;
    snapshot
        .to_runtime_registry()
        .map_err(|error| format!("invalid signer trust registry: {error}"))?
        .verify_detached(
            &signed.signature,
            &signed_bytes(claimed)?,
            // Not the epoch the signature names: a retired key can name any.
            snapshot.current_epoch,
        )
        .map_err(|error| format!("counterfactual signature rejected: {error}"))?;

    let policy = &claimed.alternative_policy.loss_matrix;
    if !policy.has_valid_id() || !policy.is_complete() {
        return Err("the signed alternative policy is not a complete loss table".to_string());
    }
    let recomputed = judge(&args.run, policy)?;
    let same_engine_build = recomputed.engine == claimed.engine;
    let recomputed = Counterfactual {
        engine: claimed.engine.clone(),
        ..recomputed
    };
    if &recomputed != claimed {
        return Err(format!(
            "judging the recorded run again gives another answer in {}",
            differing_fields(claimed, &recomputed)?.join(", ")
        ));
    }
    Ok(CounterfactualVerification {
        schema_version: FRANKENCTL_SCHEMA_VERSION.to_string(),
        trace_id: claimed.original.trace_id.clone(),
        signer_producer_id: signed.signature.producer_id.clone(),
        signer_trust_snapshot_digest: signer_digest,
        original_trust_snapshot_digest: claimed.original.trust_snapshot_digest.clone(),
        recomputed: true,
        same_engine_build,
        verdict: claimed.verdict,
        reason: claimed.reason.clone(),
        enacted: claimed.enacted,
    })
}

fn differing_fields(
    claimed: &Counterfactual,
    recomputed: &Counterfactual,
) -> Result<Vec<String>, String> {
    let fields = |value: &Counterfactual| {
        serde_json::to_value(value)
            .map_err(|error| format!("failed to encode the counterfactual: {error}"))
    };
    let (claimed, recomputed) = (fields(claimed)?, fields(recomputed)?);
    Ok(claimed
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, value)| recomputed.get(name.as_str()) != Some(*value))
        .map(|(name, _)| name.clone())
        .collect())
}

pub(super) fn usage() -> String {
    [
        "counterfactual usage:",
        "  frankenctl replay counterfactual --trace <report.json> --policy <name|policy.json>",
        "      --trust-snapshot <public-trust.json> --expected-trust-digest <sha256>",
        "      --evidence-key-file <private.seed> --evidence-producer-id <id>",
        "      [--signer-trust-snapshot <public-trust.json> --expected-signer-trust-digest <sha256>]",
        "      [--witness-trust-root <root.json> --expected-witness-trust-digest <sha256> --witness-epoch <n>]",
        "      [--out <counterfactual.json>]",
        "  frankenctl verify counterfactual --input <counterfactual.json> --trace <report.json>",
        "      --trust-snapshot <public-trust.json> --expected-trust-digest <sha256>",
        "      [--signer-trust-snapshot <public-trust.json> --expected-signer-trust-digest <sha256>]",
        "      [--witness-trust-root ...] [--out <verification.json>]",
        "",
        "notes:",
        "  Answers what a recorded run would have come to under another loss table.",
        "  The run or agent-sandbox report is authenticated and replayed exactly",
        "  first. Its program then runs again on the recorded inputs, judged by",
        "  --policy at every guard decision and at the end. Capability checks, flow",
        "  checks and the fixed containment thresholds stay as they are. No table",
        "  can choose less than such a threshold requires, and the answer says when",
        "  one decided.",
        "  --policy is balanced, conservative, permissive, or a JSON file with a",
        "  matrix_id and one loss for each pair of action and risk state. Every",
        "  answer contains both tables in that format, to copy and edit.",
        "  Imported modules are read again and must match their recorded hashes. No",
        "  other file, network or process effect is performed, and no extension is",
        "  contained. The signed answer says enacted=false and cannot stand in for",
        "  a run report, an approval or a receipt.",
        "  Exit 0: the verdict is `same` or `different`. Exit 3: it is `unknown`,",
        "  because the program would have needed an input that was not recorded.",
        "  The signer's key must be registered in --signer-trust-snapshot, which",
        "  defaults to --trust-snapshot. `frankenctl evidence init` makes a key.",
        "  verify checks the signature under the pinned registry, judges the run",
        "  again, and compares the whole answer.",
    ]
    .join("\n")
}

#[cfg(all(test, unix, not(any(target_os = "redox", target_os = "espidf"))))]
mod tests {
    use super::super::configured_evidence_tests::{directory, initialize, sandbox_fixture};
    use super::*;
    use frankenengine_engine::baseline_interpreter::HookAction;
    use frankenengine_extension_host::host_io::HostIoResponse;

    /// The guard suspends this under the balanced table.
    const RISKY: &str = "Function('return 1')();";

    /// A program recorded by a sandbox that may write files but not read them.
    struct Incident {
        dir: PathBuf,
        exit: i32,
        run: RecordedRunArgs,
        signer: RunEvidenceAuthorityArgs,
    }

    impl Incident {
        fn of(source: &str) -> Self {
            let dir = directory();
            let (_, signer) = initialize(&dir);
            let mut args = sandbox_fixture(&dir, signer.clone());
            args.emit_evidence_trust = None;
            fs::write(&args.input, source).unwrap();
            let run = RecordedRunArgs {
                trace: args.out.clone().unwrap(),
                trust: signer.trust.clone(),
                witness_trust: None,
            };
            Self {
                exit: execute_agent_sandbox(args).unwrap(),
                dir,
                run,
                signer,
            }
        }

        /// The same under `run`, which starts from a less suspicious prior.
        fn of_run(source: &str) -> Self {
            let dir = directory();
            let (_, signer) = initialize(&dir);
            let (input, trace) = (dir.join("guest.js"), dir.join("report.json"));
            fs::write(&input, source).unwrap();
            let flags = [
                "--input",
                input.to_str().unwrap(),
                "--extension-id",
                "guest",
                "--goal",
                "script",
                "--out",
                trace.to_str().unwrap(),
            ];
            let CommandSpec::Run(mut args) = parse_run_command(&flags.map(String::from)).unwrap()
            else {
                panic!("run flags");
            };
            args.evidence_authority = Some(signer.clone());
            let run = RecordedRunArgs {
                trace,
                trust: signer.trust.clone(),
                witness_trust: None,
            };
            Self {
                exit: execute_run(*args).unwrap(),
                dir,
                run,
                signer,
            }
        }

        fn command(&self, policy: &str) -> CounterfactualArgs {
            CounterfactualArgs {
                run: self.run.clone(),
                policy: policy.to_string(),
                signer: self.signer.clone(),
                out: Some(self.dir.join("counterfactual.json")),
            }
        }

        fn judged_by(&self, policy: &str) -> (i32, SignedCounterfactual) {
            let args = self.command(policy);
            let exit = execute(&args).unwrap();
            (exit, load_exact(args.out.as_deref().unwrap()).unwrap())
        }

        fn verify(&self, input: PathBuf) -> Result<CounterfactualVerification, String> {
            verify(&VerifyCounterfactualArgs {
                input,
                run: self.run.clone(),
                signer_trust: self.signer.trust.clone(),
                out: None,
            })
        }

        /// The balanced table with every loss of one action replaced.
        fn table(&self, action: ContainmentAction, loss: i64) -> String {
            let name = format!("{action}-costs-{loss}");
            let mut table = serde_json::to_value(LossMatrix::balanced()).unwrap();
            table["matrix_id"] = name.as_str().into();
            let mut replaced = 0;
            for entry in table["entries"].as_array_mut().unwrap() {
                if entry["action"] == serde_json::to_value(action).unwrap() {
                    entry["loss_millionths"] = loss.into();
                    replaced += 1;
                }
            }
            assert_eq!(replaced, 4, "one loss for each risk state");
            let path = self.dir.join(format!("{name}.json"));
            write_json_file(&path, &table).unwrap();
            path.display().to_string()
        }

        fn lenient(&self) -> String {
            self.table(ContainmentAction::Allow, 0)
        }

        fn strict(&self) -> String {
            self.table(ContainmentAction::Allow, 90_000_000)
        }

        fn replay(&self) -> ReplayArgs {
            ReplayArgs {
                trace: self.run.trace.clone(),
                compare_trace: None,
                mode: ReplayMode::Strict,
                out: None,
                fleet_trace: None,
                evidence_trust: Some(self.run.trust.clone()),
                witness_trust: None,
                tui_snapshot: None,
            }
        }
    }

    const WRITES: &str = "require('fs').writeFileSync('effect', 'ran');";

    #[test]
    fn the_same_policy_gives_the_same_answer_for_every_ending() {
        for (source, exit, outcome) in [
            ("console.log('fine');", 0, "completed"),
            (RISKY, 3, "contained"),
            (
                "require('fs').readFileSync('input');",
                2,
                "capability_denied",
            ),
        ] {
            let incident = Incident::of(source);
            assert_eq!(incident.exit, exit, "{source}");
            let (exit, signed) = incident.judged_by("balanced");
            let answer = signed.counterfactual;
            assert_eq!(exit, 0, "{source}");
            assert_eq!(answer.verdict, Verdict::Same, "{source}");
            assert_eq!(answer.recorded.outcome, outcome);
            assert_eq!(answer.alternative.as_ref(), Some(&answer.recorded));
            assert_eq!(answer.first_difference, None);
            assert_eq!(answer.recorded_policy, answer.alternative_policy);
            assert!(!answer.enacted);
            let checked = incident
                .verify(incident.dir.join("counterfactual.json"))
                .unwrap();
            assert!(checked.recomputed && checked.same_engine_build && !checked.enacted);
        }
    }

    #[test]
    fn a_lenient_policy_decides_down_to_the_fixed_threshold() {
        let incident = Incident::of_run(RISKY);
        assert_eq!(incident.exit, 3);
        let before = fs::read(&incident.run.trace).unwrap();
        let (exit, signed) = incident.judged_by(&incident.lenient());
        let answer = signed.counterfactual;
        assert_eq!((exit, answer.verdict), (0, Verdict::Different));
        assert_eq!(answer.recorded.outcome, "contained");
        assert_eq!(answer.recorded.action, "suspend");
        assert_eq!(answer.alternative.unwrap().action, "sandbox");
        let difference = answer.first_difference.unwrap();
        assert!(difference.guard_decision.is_some());
        assert_eq!(difference.recorded_action, "suspend");
        assert_eq!(difference.alternative_action, "sandbox");
        assert_eq!(difference.threshold_action.as_deref(), Some("sandbox"));
        // The recorded action is its table's cheapest. The other table would
        // rather allow the call, which the threshold does not permit.
        let cheapest = |loss: fn(&ActionLoss) -> i64| {
            let losses = difference.losses.iter();
            losses
                .min_by_key(|entry| loss(entry))
                .unwrap()
                .action
                .clone()
        };
        assert_eq!(cheapest(|entry| entry.recorded_millionths), "suspend");
        assert_eq!(cheapest(|entry| entry.alternative_millionths), "allow");
        assert!(
            answer.reason.contains("requires at least sandbox"),
            "{}",
            answer.reason
        );
        assert_eq!(fs::read(&incident.run.trace).unwrap(), before);
        incident
            .verify(incident.dir.join("counterfactual.json"))
            .unwrap();

        // A sandboxed agent starts with more risk, so there the threshold alone
        // suspends the call and no table changes that.
        let agent = Incident::of(RISKY);
        let (_, signed) = agent.judged_by(&agent.lenient());
        let answer = signed.counterfactual;
        assert_eq!(answer.verdict, Verdict::Same);
        assert_eq!(answer.recorded.action, "suspend");
        assert!(
            answer.reason.contains("requires at least suspend"),
            "{}",
            answer.reason
        );
    }

    /// A recording that ends where a stricter table stopped the program does
    /// not hold what the program would have done next. The commands record under
    /// one table only, so the recorded side is made here from the other run.
    #[test]
    fn an_effect_after_the_recorded_end_is_unknown_and_not_performed() {
        let incident = Incident::of(WRITES);
        let effect = incident.dir.join("root/effect");
        fs::write(&effect, "written after the run").unwrap();
        let (_, signed) = incident.judged_by("balanced");
        let ReplayableReport::Run(report, _) = load_replayable_report(&incident.replay()).unwrap()
        else {
            panic!("a completed run has a run report");
        };
        let mut input = report.replay_input.clone();
        assert_eq!(input.host_effect_transcript.len(), 1);
        input.host_effect_transcript.clear();
        let mut prepared = prepare_run_replay(
            &input,
            ReplayMode::Strict,
            None,
            Some(&LossMatrix::balanced()),
            &mut Vec::new(),
        )
        .unwrap();
        let alternative = match prepared.execute().unwrap().0 {
            Ok(result) => JudgedRun::completed(&prepared.orchestrator, &result),
            Err(error) => JudgedRun::failed(&prepared.orchestrator, &error),
        };
        let mut recorded = alternative.clone();
        recorded.policy = load_policy(&incident.strict()).unwrap();
        recorded.guard.truncate(1);
        recorded.guard[0].action = HookAction::Suspend;
        recorded.end.outcome = "contained".to_string();
        recorded.end.action = "suspend".to_string();

        let unrecorded = unrecorded_input(&prepared, &recorded);
        let Counterfactual {
            original, inputs, ..
        } = signed.counterfactual;
        let answer = answer(original, inputs, &recorded, &alternative, unrecorded).unwrap();
        assert_eq!(answer.verdict, Verdict::Unknown);
        assert_eq!(answer.alternative, None);
        assert_eq!(answer.first_difference.unwrap().guard_decision, Some(0));
        assert!(answer.reason.contains("fs_write"), "{}", answer.reason);
        assert_eq!(
            fs::read_to_string(&effect).unwrap(),
            "written after the run"
        );
    }

    #[test]
    fn a_stricter_policy_answers_for_an_allowed_run_without_repeating_its_effect() {
        let incident = Incident::of(WRITES);
        assert_eq!(incident.exit, 0);
        let effect = incident.dir.join("root/effect");
        fs::write(&effect, "written after the run").unwrap();
        let (exit, signed) = incident.judged_by(&incident.strict());
        let answer = signed.counterfactual;
        assert_eq!((exit, answer.verdict), (0, Verdict::Different));
        assert_eq!(answer.recorded.action, "allow");
        assert_ne!(answer.alternative.unwrap().action, "allow");
        assert_eq!(
            fs::read_to_string(&effect).unwrap(),
            "written after the run"
        );
        // Nothing the guard decides can turn a refused capability into a grant.
        let denied = Incident::of("require('fs').readFileSync('input');");
        let (_, signed) = denied.judged_by(&denied.lenient());
        assert_eq!(signed.counterfactual.verdict, Verdict::Same);
        assert_eq!(signed.counterfactual.recorded.outcome, "capability_denied");
    }

    #[test]
    fn a_changed_recording_cannot_be_judged() {
        let incident = Incident::of(&format!("performance.now(); {RISKY}"));
        let report: serde_json::Value = load_json_file(&incident.run.trace).unwrap();
        let empty = serde_json::json!([]);
        let effects: Vec<(HostIoRequest, HostIoOutcome)> = vec![(
            HostIoRequest::FsRead {
                path: "input".to_string(),
            },
            Ok(HostIoResponse::FsRead { bytes: vec![1] }),
        )];
        for (number, (field, value)) in [
            ("randomness_transcript/events", empty.clone()),
            (
                "host_effect_transcript",
                serde_json::to_value(effects).unwrap(),
            ),
            ("source", "1;".into()),
            ("ir3_hash", "0".repeat(64).into()),
        ]
        .into_iter()
        .enumerate()
        {
            let mut changed = report.clone();
            // The report leaves out an empty list of effects.
            let recorded = field
                .split('/')
                .fold(&mut changed["replay"]["replay_input"], |outer, name| {
                    &mut outer[name]
                });
            assert_ne!(*recorded, value, "{field}");
            *recorded = value;
            let mut args = incident.command("balanced");
            args.run.trace = incident.dir.join(format!("changed-{number}.json"));
            args.out = None;
            write_json_file(&args.run.trace, &changed).unwrap();
            let error = execute(&args).unwrap_err();
            assert!(
                error.contains("signed replay input rejected"),
                "{field}: {error}"
            );
        }
        // Nor can the report choose whom to trust.
        let other = directory();
        let (_, stranger) = initialize(&other);
        let mut args = incident.command("balanced");
        args.run.trust = stranger.trust.clone();
        assert!(execute(&args).is_err());
        let mut args = incident.command("balanced");
        args.run.trust.expected_digest = "0".repeat(64);
        assert!(execute(&args).is_err());
    }

    #[test]
    fn only_a_registered_signer_and_the_exact_answer_verify() {
        let incident = Incident::of(WRITES);
        // The key must belong to the registry it is named with.
        let other = directory();
        let (_, stranger) = initialize(&other);
        let mut args = incident.command("balanced");
        args.signer.key_file = stranger.key_file.clone();
        assert!(execute(&args).is_err());

        // Another operator may answer, under their own registry.
        args.signer = stranger.clone();
        assert_eq!(execute(&args).unwrap(), 0);
        let input = args.out.clone().unwrap();
        assert!(incident.verify(input.clone()).is_err());
        let theirs = VerifyCounterfactualArgs {
            input,
            run: incident.run.clone(),
            signer_trust: stranger.trust,
            out: None,
        };
        assert_eq!(
            verify(&theirs).unwrap().signer_producer_id,
            stranger.producer_id
        );
        // An answer belongs to the epoch that its registry is in.
        let mut later: EvidenceTrustSnapshot =
            load_json_file(&theirs.signer_trust.snapshot).unwrap();
        later.current_epoch = SecurityEpoch::from_raw(later.current_epoch.as_u64() + 1);
        let snapshot = other.join("later.json");
        write_json_file(&snapshot, &later).unwrap();
        let theirs_later = VerifyCounterfactualArgs {
            signer_trust: ReplayEvidenceTrustArgs {
                snapshot,
                expected_digest: later.canonical_digest().unwrap().to_hex(),
            },
            ..theirs
        };
        let error = verify(&theirs_later).unwrap_err();
        assert!(error.contains("signature rejected"), "{error}");

        // Any changed field breaks the signature.
        let (_, signed) = incident.judged_by(&incident.strict());
        let good = serde_json::to_value(&signed).unwrap();
        let changed = incident.dir.join("changed.json");
        let zeros = "0".repeat(64);
        for (path, value) in [
            ("/counterfactual/enacted", serde_json::json!(true)),
            ("/counterfactual/verdict", "same".into()),
            ("/counterfactual/reason", "because".into()),
            ("/counterfactual/original/decision_id", "other".into()),
            ("/counterfactual/inputs/source", zeros.into()),
            ("/counterfactual/alternative/action", "suspend".into()),
            (
                "/counterfactual/alternative_policy/loss_matrix/matrix_id",
                "balanced-v2".into(),
            ),
            ("/counterfactual/engine/version", "9.9.9".into()),
            ("/signature/signed_epoch", 6.into()),
        ] {
            let mut bad = good.clone();
            let field = bad.pointer_mut(path).unwrap_or_else(|| panic!("{path}"));
            assert_ne!(*field, value, "{path}");
            *field = value;
            write_json_file(&changed, &bad).unwrap();
            assert!(incident.verify(changed.clone()).is_err(), "{path}");
        }
        let mut extra = good.clone();
        extra["counterfactual"]["note"] = "unread".into();
        write_json_file(&changed, &extra).unwrap();
        assert!(incident.verify(changed.clone()).is_err());
        write_json_file(&changed, &good).unwrap();
        incident.verify(changed).unwrap();
    }

    /// A signature says what it was made for: the same key signs reports, and
    /// neither can stand in for the other.
    #[test]
    fn an_answer_and_a_run_report_do_not_share_signatures() {
        let incident = Incident::of(RISKY);
        let (_, mut signed) = incident.judged_by("balanced");
        let report: serde_json::Value = load_json_file(&incident.run.trace).unwrap();
        let of_report = report["replay"]["replay_input_signature"].clone();
        assert!(of_report.is_object(), "the report's inputs are signed");

        let mut forged = report.clone();
        forged["replay"]["replay_input_signature"] =
            serde_json::to_value(&signed.signature).unwrap();
        let mut args = incident.command("balanced");
        args.run.trace = incident.dir.join("forged.json");
        write_json_file(&args.run.trace, &forged).unwrap();
        assert!(execute(&args).is_err());

        signed.signature = serde_json::from_value(of_report).unwrap();
        let forged = incident.dir.join("forged-answer.json");
        write_json_file(&forged, &signed).unwrap();
        let error = incident.verify(forged).unwrap_err();
        assert!(error.contains("signature rejected"), "{error}");
    }

    /// The registered key could sign a wrong answer. Verification judges the
    /// run again, so the signature alone is not believed.
    #[test]
    fn a_correctly_signed_wrong_answer_is_refused() {
        let incident = Incident::of(WRITES);
        let (_, mut signed) = incident.judged_by(&incident.strict());
        signed.counterfactual.reason = "The program was harmless.".to_string();
        signed.counterfactual.verdict = Verdict::Same;
        let signer = load_configured_run_evidence_authority(&incident.signer).unwrap();
        signed.signature = signer
            .authority
            .sign_detached(
                &signed_bytes(&signed.counterfactual).unwrap(),
                signer.snapshot.current_epoch,
            )
            .unwrap();
        let wrong = incident.dir.join("wrong.json");
        write_json_file(&wrong, &signed).unwrap();
        let error = incident.verify(wrong).unwrap_err();
        assert!(
            error.contains("reason") && error.contains("verdict"),
            "{error}"
        );
    }

    #[test]
    fn an_unusable_policy_is_refused() {
        let dir = directory();
        let table = serde_json::to_value(LossMatrix::balanced()).unwrap();
        let path = dir.join("policy.json");
        let refused = |value: &serde_json::Value| {
            write_json_file(&path, value).unwrap();
            load_policy(path.to_str().unwrap()).unwrap_err()
        };
        let mut incomplete = table.clone();
        incomplete["entries"].as_array_mut().unwrap().pop();
        assert!(refused(&incomplete).contains("every pair"));
        let mut unnamed = table.clone();
        unnamed["matrix_id"] = "".into();
        assert!(refused(&unnamed).contains("matrix_id"));
        let mut unread = table.clone();
        unread["threshold"] = 1.into();
        assert!(refused(&unread).contains("does not read"));
        let twice =
            serde_json::to_string(&table)
                .unwrap()
                .replacen('{', r#"{"matrix_id":"first","#, 1);
        fs::write(&path, twice).unwrap();
        assert!(load_policy(path.to_str().unwrap()).is_err());
        write_json_file(&path, &table).unwrap();
        assert_eq!(
            load_policy(path.to_str().unwrap()).unwrap(),
            LossMatrix::balanced()
        );
        assert!(load_policy("lenient").unwrap_err().contains("balanced"));
    }

    /// A second run that saw something else says nothing about the policy.
    #[test]
    fn runs_with_different_observations_are_not_compared() {
        let incident = Incident::of(RISKY);
        let replay = incident.replay();
        let ReplayableReport::Run(report, summary) = load_replayable_report(&replay).unwrap()
        else {
            panic!("a contained run has a run report");
        };
        let (_, run) = replay_run_report(&replay, &report, summary.as_deref()).unwrap();
        assert_eq!(first_difference(&run, &run).unwrap(), None);
        let mut other = run.clone();
        other.guard[0].hook_context.instruction_count += 1;
        assert!(first_difference(&run, &other).is_err());
        let mut longer = run.clone();
        longer.end.instructions_executed += 1;
        assert!(first_difference(&run, &longer).is_err());
    }

    #[test]
    fn flags_are_given_once_and_the_trust_pin_is_required() {
        let digest = "ab".repeat(32);
        let all = [
            ("--trace", "run.json"),
            ("--policy", "permissive"),
            ("--trust-snapshot", "trust.json"),
            ("--expected-trust-digest", digest.as_str()),
            ("--evidence-key-file", "key.seed"),
            ("--evidence-producer-id", "operator"),
        ];
        let parse = |pairs: &[(&str, &str)]| {
            let args: Vec<String> = pairs
                .iter()
                .flat_map(|(flag, value)| [flag.to_string(), value.to_string()])
                .collect();
            parse_command(&args)
        };
        assert!(matches!(parse(&all), Ok(CommandSpec::Counterfactual(_))));
        for index in 0..all.len() {
            let mut fewer = all.to_vec();
            let (flag, _) = fewer.remove(index);
            assert!(parse(&fewer).unwrap_err().contains(flag));
            let mut twice = all.to_vec();
            twice.push(all[index]);
            assert!(parse(&twice).unwrap_err().contains("only once"));
        }
        let mut half = all.to_vec();
        half.push(("--signer-trust-snapshot", "other.json"));
        assert!(parse(&half).unwrap_err().contains("together"));
        let mut unknown = all.to_vec();
        unknown.push(("--enact", "true"));
        assert!(parse(&unknown).unwrap_err().contains("--enact"));
    }
}
