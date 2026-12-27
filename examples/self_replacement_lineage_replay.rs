#![forbid(unsafe_code)]
//! Replaces the implementation of one engine slot twice and follows its lineage.
//!
//! The parser slot starts with a delegate. Two approvers sign a receipt for the first native
//! version, and a demotion receipt is sealed before the promotion. The fallback then fires, the
//! slot goes back to the delegate, and a second native version takes its place. At the end the
//! program reads the stored lineage back and checks that every step starts where the one before
//! it ended.
//!
//! The receipts, signatures, fallbacks, slot registry and stored lineage are the engine's own.
//! The cells are made up: their digests are hashes of a name, no parser is swapped, and the
//! signing keys are fixed test keys.
//!
//! Run it with
//! `cargo run -p frankenengine-engine --features governance-surfaces --example self_replacement_lineage_replay`.

use std::error::Error;

use frankenengine_engine::{
    demotion_rollback::{
        CreateDemotionReceiptInput, DemotionEvidenceItem, DemotionReason, DemotionReceipt,
        DemotionSeverity,
    },
    execution_orchestrator::{ControlPlaneStateError, ExecutionOrchestrator, OrchestratorConfig},
    hash_tiers::ContentHash,
    pre_signed_demotion_fallback::{DemotionTrigger, PreSignedFallbackStore},
    security_epoch::SecurityEpoch,
    self_replacement::{
        CreateReceiptInput, ReplacementReceipt, ValidationArtifactKind, ValidationArtifactRef,
    },
    signature_preimage::SigningKey,
    slot_registry::{AuthorityEnvelope, SlotCapability, SlotId, SlotKind},
    typed_persistence_models::ReplacementLineageEntry,
};

type Outcome<T> = Result<T, Box<dyn Error>>;

const ZONE: &str = "example";
const SECOND_NS: u64 = 1_000_000_000;
const START_NS: u64 = 1_714_003_200 * SECOND_NS;

fn digest_of(cell: &str) -> String {
    format!("sha256:{}", ContentHash::compute(cell.as_bytes()).to_hex())
}

fn time_after(seconds: u64) -> String {
    format!("2024-04-25T00:00:{seconds:02}Z")
}

/// The slot with its replacements, and who may approve them.
struct Replacements {
    orchestrator: ExecutionOrchestrator,
    fallbacks: PreSignedFallbackStore,
    slot: SlotId,
    authority: AuthorityEnvelope,
    approvers: [SigningKey; 2],
    operator: SigningKey,
    last_receipt: String,
}

impl Replacements {
    fn starting_with(delegate: &str) -> Outcome<Self> {
        let slot = SlotId::new("parser")?;
        let authority = AuthorityEnvelope {
            required: vec![SlotCapability::ReadSource],
            permitted: vec![SlotCapability::ReadSource, SlotCapability::EmitIr],
        };
        let mut orchestrator = ExecutionOrchestrator::new_lab(OrchestratorConfig::default());
        orchestrator.register_replacement_slot(
            slot.clone(),
            SlotKind::Parser,
            authority.clone(),
            digest_of(delegate),
            time_after(0),
        )?;
        Ok(Self {
            orchestrator,
            fallbacks: PreSignedFallbackStore::new(),
            slot,
            authority,
            approvers: [
                SigningKey::from_bytes([1; 32])?,
                SigningKey::from_bytes([2; 32])?,
            ],
            operator: SigningKey::from_bytes([3; 32])?,
            last_receipt: "none".to_string(),
        })
    }

    fn active_cell(&self) -> Outcome<String> {
        let entry = self
            .orchestrator
            .slot_registry()
            .get(&self.slot)
            .ok_or("the slot is not registered")?;
        Ok(entry.implementation_digest.clone())
    }

    /// A receipt that two approvers have to sign, with the signatures of the first `signers`.
    fn receipt(&self, native: &str, seconds: u64, signers: usize) -> Outcome<ReplacementReceipt> {
        let old_cell = self.active_cell()?;
        let new_cell = digest_of(native);
        let mut receipt = ReplacementReceipt::create_unsigned(CreateReceiptInput {
            slot_id: &self.slot,
            old_slot_id: &self.slot,
            new_slot_id: &self.slot,
            old_cell_digest: &old_cell,
            new_cell_digest: &new_cell,
            translation_validation_proof_ref: &digest_of(&format!("proof for {native}")),
            content_hash_chain_into_lineage: &self.last_receipt,
            validation_artifacts: &[ValidationArtifactRef {
                kind: ValidationArtifactKind::EquivalenceResult,
                artifact_digest: digest_of(&format!("test results of {native}")),
                passed: true,
                summary: "same output as the cell before it".to_string(),
            }],
            rollback_token: &old_cell,
            promotion_rationale: "a native version replaces the delegate",
            timestamp_ns: START_NS + seconds * SECOND_NS,
            epoch: SecurityEpoch::from_raw(1),
            zone: ZONE,
            required_signatures: 2,
        })?;
        for key in &self.approvers[..signers] {
            receipt.add_signature(key, "approver")?;
        }
        Ok(receipt)
    }

    /// Seals the way back, then lets the orchestrator check the receipt and promote the cell.
    fn promote(&mut self, receipt: &ReplacementReceipt, seconds: u64) -> Outcome<()> {
        let promotion = receipt.promotion_id()?;
        let demotion = DemotionReceipt::create_signed(
            &self.operator,
            CreateDemotionReceiptInput {
                slot_id: &receipt.slot_id,
                demoted_cell_digest: &receipt.new_cell_digest,
                restored_cell_digest: &receipt.old_cell_digest,
                rollback_token_used: &receipt.rollback_token,
                demotion_reason: &DemotionReason::OperatorInitiated {
                    operator_id: "example-operator".to_string(),
                    reason: "signed before the promotion".to_string(),
                },
                severity: DemotionSeverity::Critical,
                evidence: &[DemotionEvidenceItem {
                    artifact_hash: ContentHash::compute(receipt.old_cell_digest.as_bytes()),
                    category: "rollback_target".to_string(),
                    collected_at_ns: receipt.timestamp_ns,
                    summary: "the cell to go back to".to_string(),
                }],
                timestamp_ns: receipt.timestamp_ns,
                epoch: receipt.epoch,
                zone: &receipt.zone,
            },
        )?;
        self.fallbacks.seal_verified_demotion_receipt(
            promotion.clone(),
            &demotion,
            &self.operator.verification_key(),
            receipt.timestamp_ns,
            receipt.epoch,
            vec![DemotionTrigger::DigestDrift],
        )?;
        self.submit(receipt, seconds)?;
        self.fallbacks.mark_promotion_applied(&promotion)?;
        self.last_receipt = promotion.to_string();
        Ok(())
    }

    fn submit(
        &mut self,
        receipt: &ReplacementReceipt,
        seconds: u64,
    ) -> Result<(), ControlPlaneStateError> {
        let trusted = self.approvers.each_ref().map(SigningKey::verification_key);
        self.orchestrator
            .promote_replacement_slot(receipt, &trusted, &self.authority, time_after(seconds))
            .map(|_| ())
    }

    /// The sealed fallback of `receipt` fires and the slot goes back to the cell before it.
    fn fall_back(&mut self, receipt: &ReplacementReceipt, seconds: u64) -> Outcome<()> {
        let now = START_NS + seconds * SECOND_NS;
        self.fallbacks
            .activate(&receipt.promotion_id()?, DemotionTrigger::DigestDrift, now)?;
        self.orchestrator.demote_replacement_slot(
            &self.slot,
            "the digest of the native cell changed",
            time_after(seconds),
            i64::try_from(now / 1_000_000)?,
        )?;
        Ok(())
    }

    fn lineage(&mut self) -> Outcome<Vec<ReplacementLineageEntry>> {
        Ok(self
            .orchestrator
            .load_replacement_lineage(Some(&self.slot))?)
    }
}

/// Follows the stored steps from `first` and returns the cell they end at.
fn follow(lineage: &[ReplacementLineageEntry], first: &str) -> Outcome<String> {
    let mut cell = first.to_string();
    for step in lineage {
        if step.source_state != cell {
            return Err(format!(
                "step {} starts at {} but the one before it ended at {cell}",
                step.sequence_id, step.source_state
            )
            .into());
        }
        cell.clone_from(&step.target_state);
    }
    Ok(cell)
}

fn main() -> Outcome<()> {
    let names = ["delegate parser", "native parser 1", "native parser 2"];
    let name_of = |digest: &str| {
        names
            .into_iter()
            .find(|name| digest_of(name) == digest)
            .unwrap_or("unknown cell")
    };
    let [delegate, first, second] = names;
    let mut replacements = Replacements::starting_with(delegate)?;

    // One approver signed. Changing the receipt to ask for one approver does not help.
    let mut changed = replacements.receipt(first, 1, 1)?;
    changed.signature_bundle.threshold = 1;
    match replacements.submit(&changed, 1) {
        Ok(()) => return Err("a receipt changed after signing was accepted".into()),
        Err(refusal) => println!("Changed receipt refused: {refusal}"),
    }

    let receipt = replacements.receipt(first, 2, 2)?;
    replacements.promote(&receipt, 2)?;
    replacements.fall_back(&receipt, 3)?;
    let receipt = replacements.receipt(second, 4, 2)?;
    replacements.promote(&receipt, 4)?;

    let lineage = replacements.lineage()?;
    println!("Stored lineage of slot {}:", replacements.slot.as_str());
    for step in &lineage {
        println!(
            "  {:<12} {} -> {}",
            step.operation_type,
            name_of(&step.source_state),
            name_of(&step.target_state)
        );
    }
    let last = follow(&lineage, &digest_of(delegate))?;
    if last != replacements.active_cell()? {
        return Err("the lineage does not end at the active cell".into());
    }
    println!(
        "It leads from {delegate} to {}, the active cell.",
        name_of(&last)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_example_runs() {
        main().expect("the example");
    }

    #[test]
    fn a_missing_step_breaks_the_lineage() {
        let mut replacements = Replacements::starting_with("a").expect("slot");
        let receipt = replacements.receipt("b", 1, 2).expect("receipt");
        replacements.promote(&receipt, 1).expect("promotion");
        replacements.fall_back(&receipt, 2).expect("fallback");
        let receipt = replacements.receipt("c", 3, 2).expect("receipt");
        replacements.promote(&receipt, 3).expect("promotion");

        let mut lineage = replacements.lineage().expect("lineage");
        assert_eq!(lineage.len(), 3);
        assert_eq!(
            follow(&lineage, &digest_of("a")).expect("unbroken"),
            digest_of("c")
        );
        lineage.remove(0);
        assert!(follow(&lineage, &digest_of("a")).is_err());
    }

    #[test]
    fn a_fallback_fires_once() {
        let mut replacements = Replacements::starting_with("a").expect("slot");
        let receipt = replacements.receipt("b", 1, 2).expect("receipt");
        assert!(replacements.fall_back(&receipt, 2).is_err());
        replacements.promote(&receipt, 1).expect("promotion");
        replacements.fall_back(&receipt, 2).expect("fallback");
        assert!(replacements.fall_back(&receipt, 3).is_err());
    }
}
