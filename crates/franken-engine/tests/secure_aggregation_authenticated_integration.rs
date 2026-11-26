//! Complete-roster aggregation through the engine's authenticated public API.
//! Each participant owns its setup and masking state. Only serialized public
//! announcements and signed masked vectors cross the coordinator boundary.

use std::collections::{BTreeMap, BTreeSet};

use dp::ParticipantId;
use dp::bonawitz::shamir::reconstruct_secret;
use dp::bonawitz::{
    BonawitzConsistencyAck, BonawitzCoordinator, BonawitzKeyAnnouncement, BonawitzMaskedInput,
    BonawitzRound0Participant, BonawitzSharePackage, BonawitzUnmaskingShares,
};
use dp::key_exchange::{KeyAnnouncement, ParticipantKeySetup, SignedMaskedContribution};
use ed25519_dalek::SigningKey;
use frankenengine_engine::secure_aggregation::{
    BonawitzTranscript, DEFAULT_FIELD_MODULUS, SecureAggregationEvent, SecureAggregationOutcome,
    SecureAggregationReject, SecureAggregationRound, append_event_line, bonawitz_threshold_t,
    collusion_threshold_k,
};
use frankenengine_engine::security_epoch::SecurityEpoch;
use rand::SeedableRng;
use rand::rngs::StdRng;

struct Transcript {
    identities: BTreeMap<ParticipantId, [u8; 32]>,
    announcements: Vec<KeyAnnouncement>,
    contributions: Vec<SignedMaskedContribution>,
    expected: Vec<i64>,
}

fn ids(n: usize) -> Vec<String> {
    (0..n)
        .map(|index| format!("independent-peer-{index:02}"))
        .collect()
}

fn round(n: usize) -> SecureAggregationRound {
    SecureAggregationRound::new(
        "authenticated-round",
        SecurityEpoch::from_raw(42),
        ids(n),
        3,
    )
}

fn transcript(round: &SecureAggregationRound, n: usize) -> Transcript {
    let signing_keys: Vec<_> = (0..n)
        .map(|index| SigningKey::from_bytes(&[index as u8 + 1; 32]))
        .collect();
    let identities: BTreeMap<_, _> = ids(n)
        .into_iter()
        .zip(&signing_keys)
        .map(|(id, key)| (ParticipantId(id), key.verifying_key().to_bytes()))
        .collect();
    let configuration = round.authenticated_configuration(&identities).unwrap();
    let setups: Vec<_> = ids(n)
        .into_iter()
        .zip(signing_keys)
        .enumerate()
        .map(|(index, (id, key))| {
            ParticipantKeySetup::new(
                &configuration,
                ParticipantId(id),
                key,
                &mut StdRng::seed_from_u64(1000 + index as u64),
            )
            .unwrap()
        })
        .collect();
    let announcements: Vec<KeyAnnouncement> = serde_json::from_slice(
        &serde_json::to_vec(
            &setups
                .iter()
                .map(|setup| setup.announcement())
                .collect::<Vec<_>>(),
        )
        .unwrap(),
    )
    .unwrap();
    let mut expected = vec![0i64; 3];
    let contributions: Vec<_> = setups
        .into_iter()
        .enumerate()
        .map(|(index, setup)| {
            // Every independent participant verifies the complete public
            // transcript before agreeing keys and masking its own input.
            let keys = configuration.verify_announcements(&announcements).unwrap();
            let mut participant = setup.complete(&keys).unwrap();
            let input = [index as i64 + 2, -(index as i64 + 1), 0];
            for (sum, value) in expected.iter_mut().zip(input) {
                *sum = (*sum + value).rem_euclid(DEFAULT_FIELD_MODULUS as i64);
            }
            participant.mask(&input).unwrap()
        })
        .collect();
    let contributions =
        serde_json::from_slice(&serde_json::to_vec(&contributions).unwrap()).unwrap();
    Transcript {
        identities,
        announcements,
        contributions,
        expected,
    }
}

fn run(round: &SecureAggregationRound, transcript: &Transcript) -> SecureAggregationOutcome {
    round.run_authenticated(
        &transcript.identities,
        &transcript.announcements,
        &transcript.contributions,
    )
}

fn assert_rejected(outcome: SecureAggregationOutcome) {
    assert!(outcome.aggregate().is_none());
    assert!(matches!(
        outcome,
        SecureAggregationOutcome::Rejected {
            participant_count: 0,
            ..
        }
    ));
}

#[test]
fn independent_participants_aggregate_through_engine_for_all_fleet_sizes() {
    for n in [3, 7, 25] {
        let coordinator = round(n);
        let transcript = transcript(&coordinator, n);
        let outcome = run(&coordinator, &transcript);
        assert_eq!(outcome.aggregate(), Some(transcript.expected.as_slice()));
        assert!(matches!(outcome, SecureAggregationOutcome::Aggregated {
            participant_count, expected_count, epoch, ..
        } if participant_count == n as u32 && expected_count == n as u32
            && epoch == SecurityEpoch::from_raw(42)));
    }
}

#[test]
fn wire_order_does_not_change_authenticated_sum() {
    let coordinator = round(7);
    let mut transcript = transcript(&coordinator, 7);
    transcript.announcements.reverse();
    transcript.contributions.rotate_left(3);
    assert_eq!(
        run(&coordinator, &transcript).aggregate(),
        Some(transcript.expected.as_slice())
    );
}

#[test]
fn security_epoch_is_cryptographically_bound() {
    let transcript = transcript(&round(3), 3);
    let changed_epoch = SecureAggregationRound::new(
        "authenticated-round",
        SecurityEpoch::from_raw(43),
        ids(3),
        3,
    );
    assert_rejected(run(&changed_epoch, &transcript));
}

#[test]
fn round_dimension_and_modulus_are_cryptographically_bound() {
    let transcript = transcript(&round(3), 3);
    for changed_round in [
        SecureAggregationRound::new("another-round", SecurityEpoch::from_raw(42), ids(3), 3),
        SecureAggregationRound::new(
            "authenticated-round",
            SecurityEpoch::from_raw(42),
            ids(3),
            4,
        ),
        SecureAggregationRound::with_field_modulus(
            "authenticated-round",
            SecurityEpoch::from_raw(42),
            ids(3),
            3,
            65537,
        ),
    ] {
        assert_rejected(run(&changed_round, &transcript));
    }
}

#[test]
fn trusted_identity_roster_must_match_engine_policy() {
    let coordinator = round(3);
    let mut transcript = transcript(&coordinator, 3);
    let removed_id = ParticipantId(ids(3)[0].clone());
    let removed_key = transcript.identities.remove(&removed_id).unwrap();
    assert!(matches!(
        coordinator.authenticated_configuration(&transcript.identities),
        Err(SecureAggregationReject::DroppedPeer { .. })
    ));
    transcript.identities.insert(removed_id, removed_key);
    transcript.identities.insert(
        ParticipantId("unexpected-peer".into()),
        SigningKey::from_bytes(&[99; 32]).verifying_key().to_bytes(),
    );
    assert!(matches!(
        coordinator.authenticated_configuration(&transcript.identities),
        Err(SecureAggregationReject::UnexpectedPeer { .. })
    ));
}

#[test]
fn identity_substitution_cannot_authenticate_existing_transcript() {
    let coordinator = round(3);
    let mut transcript = transcript(&coordinator, 3);
    transcript.identities.insert(
        ParticipantId(ids(3)[0].clone()),
        SigningKey::from_bytes(&[99; 32]).verifying_key().to_bytes(),
    );
    assert_rejected(run(&coordinator, &transcript));
}

#[test]
fn tampered_announcements_or_masked_updates_produce_no_sum() {
    let coordinator = round(3);
    let mut transcript = transcript(&coordinator, 3);
    transcript.announcements[0].signature[0] ^= 1;
    assert_rejected(run(&coordinator, &transcript));
    transcript.announcements[0].signature[0] ^= 1;
    transcript.contributions[0].masked_values[0] ^= 1;
    assert_rejected(run(&coordinator, &transcript));
}

#[test]
fn missing_or_duplicate_peer_never_produces_partial_aggregate() {
    let coordinator = round(3);
    let mut transcript = transcript(&coordinator, 3);
    let removed = transcript.contributions.pop().unwrap();
    assert_rejected(run(&coordinator, &transcript));
    transcript.contributions.push(removed);
    transcript.contributions[1] = transcript.contributions[0].clone();
    assert_rejected(run(&coordinator, &transcript));
    transcript.announcements.pop();
    assert_rejected(run(&coordinator, &transcript));
}

#[test]
fn invalid_configuration_is_rejected_before_key_setup() {
    let identities = transcript(&round(3), 3).identities;
    for invalid_round in [
        SecureAggregationRound::new(" ", SecurityEpoch::GENESIS, ids(3), 3),
        SecureAggregationRound::new("round", SecurityEpoch::GENESIS, Vec::<String>::new(), 3),
        SecureAggregationRound::new("round", SecurityEpoch::GENESIS, ids(2), 3),
        SecureAggregationRound::new("round", SecurityEpoch::GENESIS, ids(3), 0),
        SecureAggregationRound::with_field_modulus("round", SecurityEpoch::GENESIS, ids(3), 3, 1),
    ] {
        assert!(
            invalid_round
                .authenticated_configuration(&identities)
                .is_err()
        );
        assert!(
            invalid_round
                .bonawitz_configuration(&identities, None)
                .is_err()
        );
    }
}

// ============================================================================
// Full Bonawitz et al. (2017) 5-Round Double-Masking + GF(256) Shamir
// Threshold Dropout Recovery + Active Consistency Integration Suite (QQ.2)
// ============================================================================

struct BonawitzFixture {
    round: SecureAggregationRound,
    ids: Vec<ParticipantId>,
    signing_keys: BTreeMap<ParticipantId, SigningKey>,
    identities: BTreeMap<ParticipantId, [u8; 32]>,
    inputs: BTreeMap<ParticipantId, Vec<i64>>,
    modulus: u64,
    dimension: usize,
}

impl BonawitzFixture {
    fn new(name: &str, n: usize, dimension: usize, modulus: u64) -> Self {
        let raw_ids = ids(n);
        let round = SecureAggregationRound::with_field_modulus(
            name,
            SecurityEpoch::from_raw(42),
            raw_ids.clone(),
            dimension,
            modulus,
        );
        let mut ids = Vec::with_capacity(n);
        let mut signing_keys = BTreeMap::new();
        let mut identities = BTreeMap::new();
        let mut inputs = BTreeMap::new();
        for (idx, raw) in raw_ids.into_iter().enumerate() {
            let id = ParticipantId(raw);
            let mut key_bytes = [0u8; 32];
            key_bytes[0] = (idx + 1) as u8;
            key_bytes[1] = 0xA5;
            key_bytes[31] = (idx as u8).wrapping_mul(13).wrapping_add(7);
            let sk = SigningKey::from_bytes(&key_bytes);
            identities.insert(id.clone(), sk.verifying_key().to_bytes());
            signing_keys.insert(id.clone(), sk);
            let vec: Vec<i64> = (0..dimension)
                .map(|d| (idx as i64 + 1) * 19 - (d as i64) * 5)
                .collect();
            inputs.insert(id.clone(), vec);
            ids.push(id);
        }
        Self {
            round,
            ids,
            signing_keys,
            identities,
            inputs,
            modulus,
            dimension,
        }
    }

    fn expected_sum(&self, survivors: &BTreeSet<ParticipantId>) -> Vec<i64> {
        let modulus = i128::from(self.modulus);
        let mut sum = vec![0i128; self.dimension];
        for id in survivors {
            for (slot, &val) in sum.iter_mut().zip(self.inputs[id].iter()) {
                *slot = (*slot + i128::from(val)).rem_euclid(modulus);
            }
        }
        sum.into_iter().map(|v| v as i64).collect()
    }

    /// Execute independent participants across all 5 Bonawitz rounds, serializing
    /// EVERY wire message through JSON so only public wire bytes cross boundaries.
    fn build_transcript(
        &self,
        drop_r0: &[usize],
        drop_r1: &[usize],
        drop_r2: &[usize],
        drop_r3: &[usize],
        drop_r4: &[usize],
        seed: u64,
    ) -> (BonawitzTranscript, BTreeSet<ParticipantId>) {
        let cfg = self
            .round
            .bonawitz_configuration(&self.identities, None)
            .expect("valid bonawitz config");
        let mut coord = BonawitzCoordinator::new(cfg.clone());
        let mut rng = StdRng::seed_from_u64(seed);

        // Round 0
        let mut r0_peers = BTreeMap::new();
        let mut anns = Vec::new();
        for (idx, id) in self.ids.iter().enumerate() {
            if drop_r0.contains(&idx) {
                continue;
            }
            let p = BonawitzRound0Participant::new(
                &cfg,
                id.clone(),
                self.signing_keys[id].clone(),
                &mut rng,
            )
            .unwrap();
            anns.push(p.announcement().clone());
            r0_peers.insert(id.clone(), p);
        }
        let announcements: Vec<BonawitzKeyAnnouncement> =
            serde_json::from_slice(&serde_json::to_vec(&anns).unwrap()).unwrap();
        let roster = coord.accept_round0_announcements(&announcements).unwrap();
        let roster = serde_json::from_slice(&serde_json::to_vec(&roster).unwrap()).unwrap();

        // Round 1
        let mut r1_peers = BTreeMap::new();
        let mut pkgs = Vec::new();
        for (idx, id) in self.ids.iter().enumerate() {
            let Some(peer) = r0_peers.remove(id) else {
                continue;
            };
            if drop_r1.contains(&idx) {
                continue;
            }
            let (p1, pkg) = peer.advance_to_round1(&roster, &mut rng).unwrap();
            pkgs.push(pkg);
            r1_peers.insert(id.clone(), p1);
        }
        let share_packages: Vec<BonawitzSharePackage> =
            serde_json::from_slice(&serde_json::to_vec(&pkgs).unwrap()).unwrap();
        let forwarded = coord.accept_round1_share_packages(&share_packages).unwrap();
        let forwarded: Vec<BonawitzSharePackage> =
            serde_json::from_slice(&serde_json::to_vec(&forwarded).unwrap()).unwrap();

        // Round 2
        let mut r2_peers = BTreeMap::new();
        let mut masked_msgs = Vec::new();
        for (idx, id) in self.ids.iter().enumerate() {
            let Some(peer) = r1_peers.remove(id) else {
                continue;
            };
            if drop_r2.contains(&idx) {
                continue;
            }
            let (p2, msg) = peer
                .submit_masked_input(&forwarded, &self.inputs[id])
                .unwrap();
            masked_msgs.push(msg);
            r2_peers.insert(id.clone(), p2);
        }
        let masked_inputs: Vec<BonawitzMaskedInput> =
            serde_json::from_slice(&serde_json::to_vec(&masked_msgs).unwrap()).unwrap();
        let u3_set = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();

        // Round 3
        let mut r3_peers = BTreeMap::new();
        let mut acks = Vec::new();
        for (idx, id) in self.ids.iter().enumerate() {
            let Some(peer) = r2_peers.remove(id) else {
                continue;
            };
            if drop_r3.contains(&idx) {
                continue;
            }
            let (p3, ack) = peer.sign_survivor_set(&u3_set).unwrap();
            acks.push(ack);
            r3_peers.insert(id.clone(), p3);
        }
        let consistency_acks: Vec<BonawitzConsistencyAck> =
            serde_json::from_slice(&serde_json::to_vec(&acks).unwrap()).unwrap();
        let verified_acks = coord
            .accept_round3_consistency_acks(&consistency_acks)
            .unwrap();

        // Round 4
        let mut unmasking = Vec::new();
        for (idx, id) in self.ids.iter().enumerate() {
            let Some(peer) = r3_peers.remove(id) else {
                continue;
            };
            if drop_r4.contains(&idx) {
                continue;
            }
            unmasking.push(peer.produce_unmasking_shares(&verified_acks).unwrap());
        }
        let unmasking_shares: Vec<BonawitzUnmaskingShares> =
            serde_json::from_slice(&serde_json::to_vec(&unmasking).unwrap()).unwrap();

        let transcript = BonawitzTranscript {
            announcements,
            share_packages,
            masked_inputs,
            consistency_acks,
            unmasking_shares,
        };
        let wire_transcript: BonawitzTranscript =
            serde_json::from_slice(&serde_json::to_vec(&transcript).unwrap()).unwrap();
        (wire_transcript, u3_set)
    }
}

#[test]
fn bonawitz_engine_round_trip_n3_strict_and_threshold() {
    let fixture = BonawitzFixture::new("bonawitz-n3", 3, 4, DEFAULT_FIELD_MODULUS);
    assert_eq!(fixture.round.collusion_threshold_k(), 0);
    assert_eq!(fixture.round.bonawitz_threshold_t(), 2);
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[], &[], &[], 101);
    let expected = fixture.expected_sum(&survivors);
    for allow_dropouts in [false, true] {
        let outcome = fixture.round.run_bonawitz_authenticated(
            &fixture.identities,
            &transcript,
            allow_dropouts,
        );
        assert_eq!(outcome.aggregate(), Some(expected.as_slice()));
        assert!(matches!(
            outcome,
            SecureAggregationOutcome::Aggregated {
                participant_count: 3,
                expected_count: 3,
                collusion_threshold_k: 0,
                ..
            }
        ));
    }
}

#[test]
fn bonawitz_engine_round_trip_n7_strict_and_threshold() {
    let fixture = BonawitzFixture::new("bonawitz-n7", 7, 6, DEFAULT_FIELD_MODULUS);
    assert_eq!(fixture.round.collusion_threshold_k(), 2);
    assert_eq!(fixture.round.bonawitz_threshold_t(), 5);
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[], &[], &[], 102);
    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, false);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
}

#[test]
fn bonawitz_engine_round_trip_n25_complete_roster() {
    let fixture = BonawitzFixture::new("bonawitz-n25", 25, 8, DEFAULT_FIELD_MODULUS);
    assert_eq!(fixture.round.collusion_threshold_k(), 8);
    assert_eq!(fixture.round.bonawitz_threshold_t(), 17);
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[], &[], &[], 103);
    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, false);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
}

#[test]
fn bonawitz_engine_n3_single_round2_dropout_recovers_in_threshold_mode_and_rejects_in_strict_mode()
{
    let fixture = BonawitzFixture::new("bonawitz-n3-drop", 3, 4, DEFAULT_FIELD_MODULUS);
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[2], &[], &[], 104);
    assert_eq!(survivors.len(), 2);

    // Threshold mode recovers exact sum of surviving peers {0, 1} via Shamir s_2^SK.
    let ok = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
    assert_eq!(
        ok.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
    assert!(matches!(
        ok,
        SecureAggregationOutcome::Aggregated {
            participant_count: 2,
            expected_count: 3,
            ..
        }
    ));

    // Strict mode rejects fail-closed with DroppedPeer.
    let rejected =
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &transcript, false);
    assert!(matches!(
        rejected.reject_reason(),
        Some(SecureAggregationReject::DroppedPeer { participant_id })
            if participant_id == fixture.ids[2].as_str()
    ));
    assert_rejected(rejected);
}

#[test]
fn bonawitz_engine_n7_two_dropouts_across_rounds_recover_exact_sum() {
    let fixture = BonawitzFixture::new("bonawitz-n7-drop", 7, 5, DEFAULT_FIELD_MODULUS);
    // Drop peer 1 in R2 (orphaned pairwise mask -> s_1^SK recovery) and peer 5 in R4 (b_5 recovery).
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[1], &[], &[5], 105);
    assert_eq!(survivors.len(), 6);
    assert_eq!(transcript.unmasking_shares.len(), 5);
    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
}

#[test]
fn bonawitz_engine_n7_round3_consistency_dropout_recovers_exact_sum() {
    let fixture = BonawitzFixture::new("bonawitz-n7-r3-drop", 7, 4, DEFAULT_FIELD_MODULUS);
    // Peers 0 and 6 submit in R2, then drop before R3 consistency check.
    // Remaining 5 == t peers sign U3 and reconstruct b_0, b_6 cleanly.
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[], &[0, 6], &[], 106);
    assert_eq!(survivors.len(), 7);
    assert_eq!(transcript.consistency_acks.len(), 5);
    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
    // Strict mode (`allow_threshold_dropouts = false`) must reject even late R3/R4 dropouts.
    let strict_rejected =
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &transcript, false);
    assert!(matches!(
        strict_rejected.reject_reason(),
        Some(SecureAggregationReject::DroppedPeer { participant_id })
            if participant_id == fixture.ids[0].as_str()
    ));
    assert_rejected(strict_rejected);
}

#[test]
fn bonawitz_engine_n25_eight_dropouts_across_all_rounds_recover_exact_sum() {
    let fixture = BonawitzFixture::new("bonawitz-n25-drop", 25, 6, DEFAULT_FIELD_MODULUS);
    // 25 peers, k = 8, t = 17 => tolerate 8 dropouts: 2 in R0, 2 in R1, 2 in R2, 1 in R3, 1 in R4.
    let (transcript, survivors) =
        fixture.build_transcript(&[0, 1], &[2, 3], &[4, 5], &[6], &[7], 107);
    assert_eq!(survivors.len(), 19);
    assert_eq!(transcript.unmasking_shares.len(), 17);
    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
}

#[test]
fn bonawitz_engine_strict_mode_rejects_dropouts_for_n7_and_n25() {
    for n in [7usize, 25] {
        let fixture =
            BonawitzFixture::new(&format!("strict-drop-{n}"), n, 3, DEFAULT_FIELD_MODULUS);
        let (transcript, _) = fixture.build_transcript(&[], &[], &[0], &[], &[], 108 + n as u64);
        let outcome =
            fixture
                .round
                .run_bonawitz_authenticated(&fixture.identities, &transcript, false);
        assert!(matches!(
            outcome.reject_reason(),
            Some(SecureAggregationReject::DroppedPeer { .. })
        ));
        assert_rejected(outcome);
    }
}

#[test]
fn bonawitz_engine_wire_order_permutations_do_not_change_sum() {
    let fixture = BonawitzFixture::new("bonawitz-perm", 7, 5, DEFAULT_FIELD_MODULUS);
    let (mut transcript, survivors) = fixture.build_transcript(&[], &[], &[2], &[], &[4], 109);
    transcript.announcements.reverse();
    transcript.share_packages.rotate_left(2);
    transcript.masked_inputs.reverse();
    transcript.consistency_acks.rotate_right(1);
    transcript.unmasking_shares.reverse();

    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
}

#[test]
fn bonawitz_engine_near_i64_max_modulus_and_negative_inputs_are_exact() {
    let mut fixture = BonawitzFixture::new("bonawitz-big-mod", 7, 4, i64::MAX as u64);
    fixture
        .inputs
        .insert(fixture.ids[0].clone(), vec![i64::MAX - 3, -1, 0, 999]);
    fixture
        .inputs
        .insert(fixture.ids[1].clone(), vec![7, -2, i64::MAX - 1, -999]);
    fixture
        .inputs
        .insert(fixture.ids[2].clone(), vec![i64::MAX - 9, 3, 1, 42]);
    let (transcript, survivors) = fixture.build_transcript(&[], &[], &[6], &[], &[], 110);
    let outcome = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
    assert_eq!(
        outcome.aggregate(),
        Some(fixture.expected_sum(&survivors).as_slice())
    );
}

#[test]
fn bonawitz_engine_cryptographically_binds_epoch_round_dimension_and_modulus() {
    let fixture = BonawitzFixture::new("bonawitz-bind", 7, 4, DEFAULT_FIELD_MODULUS);
    let (transcript, _) = fixture.build_transcript(&[], &[], &[], &[], &[], 111);
    let raw_ids = ids(7);

    for mismatched in [
        SecureAggregationRound::new(
            "bonawitz-bind",
            SecurityEpoch::from_raw(43),
            raw_ids.clone(),
            4,
        ),
        SecureAggregationRound::new(
            "other-round",
            SecurityEpoch::from_raw(42),
            raw_ids.clone(),
            4,
        ),
        SecureAggregationRound::new(
            "bonawitz-bind",
            SecurityEpoch::from_raw(42),
            raw_ids.clone(),
            5,
        ),
        SecureAggregationRound::with_field_modulus(
            "bonawitz-bind",
            SecurityEpoch::from_raw(42),
            raw_ids,
            4,
            65_537,
        ),
    ] {
        assert_rejected(mismatched.run_bonawitz_authenticated(
            &fixture.identities,
            &transcript,
            true,
        ));
    }
}

#[test]
fn bonawitz_engine_rejects_below_threshold_dropouts_at_every_round() {
    let fixture = BonawitzFixture::new("bonawitz-below", 7, 4, DEFAULT_FIELD_MODULUS);
    let (base, _) = fixture.build_transcript(&[], &[], &[], &[], &[], 112);

    // Below threshold t = 5 in Round 0 (4 announcements)
    let mut t_r0 = base.clone();
    t_r0.announcements.truncate(4);
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t_r0, true),
    );

    // Below threshold in Round 1 (4 share packages)
    let mut t_r1 = base.clone();
    t_r1.share_packages.truncate(4);
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t_r1, true),
    );

    // Below threshold in Round 2 (4 masked inputs)
    let mut t_r2 = base.clone();
    t_r2.masked_inputs.truncate(4);
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t_r2, true),
    );

    // Below threshold in Round 3 (4 consistency acks)
    let mut t_r3 = base.clone();
    t_r3.consistency_acks.truncate(4);
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t_r3, true),
    );

    // Below threshold in Round 4 (4 unmasking packages)
    let mut t_r4 = base;
    t_r4.unmasking_shares.truncate(4);
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t_r4, true),
    );
}

#[test]
fn bonawitz_engine_rejects_forged_signatures_across_all_five_rounds() {
    let fixture = BonawitzFixture::new("bonawitz-forged", 7, 4, DEFAULT_FIELD_MODULUS);
    let (base, _) = fixture.build_transcript(&[], &[], &[6], &[], &[], 113);

    let mut t0 = base.clone();
    t0.announcements[0].signature[0] ^= 1;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t0, true),
    );

    let mut t1 = base.clone();
    t1.share_packages[0].signature[0] ^= 1;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t1, true),
    );

    let mut t2 = base.clone();
    t2.masked_inputs[0].signature[0] ^= 1;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t2, true),
    );

    let mut t3 = base.clone();
    t3.consistency_acks[0].signature[0] ^= 1;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t3, true),
    );

    let mut t4 = base;
    t4.unmasking_shares[0].signature[0] ^= 1;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &t4, true),
    );
}

#[test]
fn bonawitz_engine_rejects_duplicate_messages_in_any_round() {
    let fixture = BonawitzFixture::new("bonawitz-dup", 7, 4, DEFAULT_FIELD_MODULUS);
    let (base, _) = fixture.build_transcript(&[], &[], &[], &[], &[], 114);

    let mut d0 = base.clone();
    d0.announcements[1] = d0.announcements[0].clone();
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &d0, true),
    );

    let mut d1 = base.clone();
    d1.share_packages[1] = d1.share_packages[0].clone();
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &d1, true),
    );

    let mut d2 = base.clone();
    d2.masked_inputs[1] = d2.masked_inputs[0].clone();
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &d2, true),
    );

    let mut d3 = base.clone();
    d3.consistency_acks[1] = d3.consistency_acks[0].clone();
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &d3, true),
    );

    let mut d4 = base;
    d4.unmasking_shares[1] = d4.unmasking_shares[0].clone();
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &d4, true),
    );
}

#[test]
fn bonawitz_engine_rejects_split_view_equivocation_in_consistency_acks() {
    let fixture = BonawitzFixture::new("bonawitz-equiv", 7, 4, DEFAULT_FIELD_MODULUS);
    let cfg = fixture
        .round
        .bonawitz_configuration(&fixture.identities, None)
        .unwrap();
    let mut coord = BonawitzCoordinator::new(cfg.clone());
    let mut rng = StdRng::seed_from_u64(115);

    let mut r0_peers = BTreeMap::new();
    let mut announcements = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &cfg,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )
        .unwrap();
        announcements.push(p.announcement().clone());
        r0_peers.insert(id.clone(), p);
    }
    let roster = coord.accept_round0_announcements(&announcements).unwrap();
    let mut r1_peers = BTreeMap::new();
    let mut share_packages = Vec::new();
    for (id, p) in r0_peers {
        let (p1, pkg) = p.advance_to_round1(&roster, &mut rng).unwrap();
        share_packages.push(pkg);
        r1_peers.insert(id, p1);
    }
    let forwarded = coord.accept_round1_share_packages(&share_packages).unwrap();
    let mut r2_peers = BTreeMap::new();
    let mut masked_inputs = Vec::new();
    for (id, p) in r1_peers {
        let (p2, msg) = p
            .submit_masked_input(&forwarded, &fixture.inputs[&id])
            .unwrap();
        masked_inputs.push(msg);
        r2_peers.insert(id, p2);
    }
    let u3_full = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();

    // Peer 0 legitimately signs a conflicting U3 view excluding peer 6, while
    // peers 1..6 sign the real U3 view. Every signature is valid Ed25519, so
    // only split-view U3 equivocation detection rejects the transcript.
    let mut conflicting_u3 = u3_full.clone();
    conflicting_u3.remove(&fixture.ids[6]);
    let mut consistency_acks = Vec::new();
    for (idx, id) in fixture.ids.iter().enumerate() {
        let peer = r2_peers.remove(id).unwrap();
        let target = if idx == 0 { &conflicting_u3 } else { &u3_full };
        let (_p3, ack) = peer.sign_survivor_set(target).unwrap();
        consistency_acks.push(ack);
    }
    let transcript = BonawitzTranscript {
        announcements,
        share_packages,
        masked_inputs,
        consistency_acks,
        unmasking_shares: Vec::new(),
    };
    assert_rejected(fixture.round.run_bonawitz_authenticated(
        &fixture.identities,
        &transcript,
        true,
    ));
}

#[test]
fn bonawitz_engine_rejects_corrupted_shamir_share_and_active_s_sk_injection() {
    let fixture = BonawitzFixture::new("bonawitz-corrupt-share", 7, 4, DEFAULT_FIELD_MODULUS);
    let (base, _) = fixture.build_transcript(&[], &[], &[6], &[], &[], 116);

    // Case 1: Corrupt a share byte in unmasking_shares[0] (triggers signature/share rejection).
    let mut tampered = base.clone();
    tampered.unmasking_shares[0]
        .dropout_mask_key_shares
        .get_mut(&fixture.ids[6])
        .unwrap()
        .y[0] ^= 0x01;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &tampered, true),
    );

    // Case 2: Attempt to inject an active survivor's ID into dropout_mask_key_shares.
    let mut injected = base;
    let stolen = injected.unmasking_shares[0].dropout_mask_key_shares[&fixture.ids[6]].clone();
    injected.unmasking_shares[0]
        .dropout_mask_key_shares
        .insert(fixture.ids[0].clone(), stolen);
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &injected, true),
    );
}

#[test]
fn bonawitz_engine_rejects_identity_substitution_and_out_of_field_masked_values() {
    let fixture = BonawitzFixture::new("bonawitz-sub", 7, 4, 1_000);
    let (base, _) = fixture.build_transcript(&[], &[], &[], &[], &[], 117);

    // Identity substitution rejects entire transcript.
    let mut swapped_ids = fixture.identities.clone();
    swapped_ids.insert(
        fixture.ids[0].clone(),
        SigningKey::from_bytes(&[0xEE; 32])
            .verifying_key()
            .to_bytes(),
    );
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&swapped_ids, &base, true),
    );

    // Out-of-field masked value rejects fail-closed.
    let mut bad_val = base.clone();
    bad_val.masked_inputs[0].masked_values[0] = 1_000;
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &bad_val, true),
    );

    // Wrong dimension rejects fail-closed.
    let mut bad_dim = base;
    bad_dim.masked_inputs[0].masked_values.pop();
    assert_rejected(
        fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &bad_dim, true),
    );
}

#[test]
fn bonawitz_engine_coordinator_view_and_k_colluder_privacy_probe_n7_and_n25() {
    for n in [7usize, 25] {
        let k = collusion_threshold_k(n) as usize;
        let t = bonawitz_threshold_t(n);
        assert!(t > k && 2 * t >= n + k + 1);

        let fixture =
            BonawitzFixture::new(&format!("privacy-probe-{n}"), n, 6, DEFAULT_FIELD_MODULUS);
        // Last peer drops after R1 so we inspect BOTH active survivor non-disclosure
        // AND k-colluder sub-threshold Shamir non-recovery on real wire shares.
        let dropped_idx = n - 1;
        let (transcript, survivors) =
            fixture.build_transcript(&[], &[], &[dropped_idx], &[], &[], 200 + n as u64);

        // 1. Coordinator never receives ANY active survivor's s_v^SK share,
        //    and never receives the dropped peer's b_w share.
        for pkg in &transcript.unmasking_shares {
            for active in &survivors {
                assert!(
                    !pkg.dropout_mask_key_shares.contains_key(active),
                    "n={n}: active survivor {active:?} s_sk share leaked to coordinator"
                );
            }
            assert!(
                !pkg.survivor_self_mask_shares
                    .contains_key(&fixture.ids[dropped_idx]),
                "n={n}: dropped peer b_w share leaked alongside s_w^SK"
            );
        }

        // 2. Any k colluders (< t) pooling their real Shamir shares cannot
        //    reconstruct either a dropped peer's s_w^SK OR an active peer's b_0!
        let k_dropout_shares: Vec<_> = transcript
            .unmasking_shares
            .iter()
            .take(k)
            .map(|pkg| pkg.dropout_mask_key_shares[&fixture.ids[dropped_idx]].clone())
            .collect();
        assert_eq!(k_dropout_shares.len(), k);
        assert!(
            reconstruct_secret(&k_dropout_shares, t).is_err(),
            "n={n}: k={k} colluders must never reconstruct threshold t={t} secret"
        );

        let k_self_mask_shares: Vec<_> = transcript
            .unmasking_shares
            .iter()
            .take(k)
            .map(|pkg| pkg.survivor_self_mask_shares[&fixture.ids[0]].clone())
            .collect();
        assert!(
            reconstruct_secret(&k_self_mask_shares, t).is_err(),
            "n={n}: k={k} colluders must never reconstruct active b_0"
        );

        // 3. No active peer's masked wire vector equals its canonical plaintext input.
        let modulus = i128::from(fixture.modulus);
        for msg in &transcript.masked_inputs {
            let canonical: Vec<i64> = fixture.inputs[&msg.participant_id]
                .iter()
                .map(|&v| i128::from(v).rem_euclid(modulus) as i64)
                .collect();
            assert_ne!(msg.masked_values, canonical);
        }

        // 4. Coordinator still recovers the exact aggregate sum of all survivors.
        let outcome =
            fixture
                .round
                .run_bonawitz_authenticated(&fixture.identities, &transcript, true);
        assert_eq!(
            outcome.aggregate(),
            Some(fixture.expected_sum(&survivors).as_slice())
        );
    }
}

#[test]
fn bonawitz_engine_honest_peers_reject_tampered_share_mac_before_round2() {
    let fixture = BonawitzFixture::new("bonawitz-mac", 3, 4, DEFAULT_FIELD_MODULUS);
    let cfg = fixture
        .round
        .bonawitz_configuration(&fixture.identities, None)
        .unwrap();
    let mut coord = BonawitzCoordinator::new(cfg.clone());
    let mut rng = StdRng::seed_from_u64(301);

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &cfg,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )
        .unwrap();
        anns.push(p.announcement().clone());
        r0_peers.insert(id.clone(), p);
    }
    let roster = coord.accept_round0_announcements(&anns).unwrap();
    let mut r1_peers = BTreeMap::new();
    let mut pkgs = Vec::new();
    for (id, p) in r0_peers {
        let (p1, pkg) = p.advance_to_round1(&roster, &mut rng).unwrap();
        pkgs.push(pkg);
        r1_peers.insert(id, p1);
    }

    // Tamper encrypted share ciphertext from peer 0 to peer 1:
    // peer 1 must fail closed before Round 2 masking!
    pkgs[0]
        .encrypted_shares
        .get_mut(&fixture.ids[1])
        .unwrap()
        .ciphertext[0] ^= 0xFF;
    let p1 = r1_peers.remove(&fixture.ids[1]).unwrap();
    assert!(
        p1.submit_masked_input(&pkgs, &fixture.inputs[&fixture.ids[1]])
            .is_err()
    );
}

#[test]
fn bonawitz_and_key_exchange_logged_events_emit_valid_jsonl_for_all_fleet_sizes() {
    let dir = std::env::temp_dir().join(format!("qq2_auth_events_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("events.jsonl");
    let _ = std::fs::remove_file(&path);

    let mut expected_lines = 0usize;
    for n in [3usize, 7, 25] {
        // 1. Authenticated complete-roster path (`run_authenticated_logged`).
        let cr_round = round(n);
        let cr_tx = transcript(&cr_round, n);
        let (cr_outcome, cr_event) = cr_round.run_authenticated_logged(
            &cr_tx.identities,
            &cr_tx.announcements,
            &cr_tx.contributions,
        );
        assert!(cr_outcome.is_aggregated());
        assert_eq!(cr_event.event, "secure_aggregation_round_aggregated");
        assert_eq!(cr_event.participant_count, n as u32);
        assert_eq!(cr_event.collusion_threshold_k, collusion_threshold_k(n));
        append_event_line(&path, &cr_event).unwrap();
        expected_lines += 1;

        // 2. Bonawitz 5-round threshold path (`run_bonawitz_logged`) — accepted with 1 dropout.
        let fx = BonawitzFixture::new(&format!("logged-bonawitz-{n}"), n, 4, DEFAULT_FIELD_MODULUS);
        let (b_tx, survivors) = fx.build_transcript(&[], &[], &[n - 1], &[], &[], 400 + n as u64);
        let (b_ok, b_ok_event) = fx.round.run_bonawitz_logged(&fx.identities, &b_tx, true);
        assert!(b_ok.is_aggregated());
        assert_eq!(b_ok_event.event, "secure_aggregation_round_aggregated");
        assert_eq!(b_ok_event.participant_count, survivors.len() as u32);
        assert_eq!(b_ok_event.expected_participant_count, n as u32);
        assert_eq!(b_ok_event.collusion_threshold_k, collusion_threshold_k(n));
        append_event_line(&path, &b_ok_event).unwrap();
        expected_lines += 1;

        // 3. Bonawitz strict mode rejects that exact same 1-dropout transcript and logs rejection.
        let (b_rej, b_rej_event) = fx.round.run_bonawitz_logged(&fx.identities, &b_tx, false);
        assert!(!b_rej.is_aggregated());
        assert_eq!(b_rej_event.event, "secure_aggregation_round_rejected");
        assert_eq!(b_rej_event.outcome, "dropped_peer");
        assert_eq!(b_rej_event.aggregate_dimension, 0);
        append_event_line(&path, &b_rej_event).unwrap();
        expected_lines += 1;
    }

    let contents = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = contents.lines().collect();
    assert_eq!(lines.len(), expected_lines);
    for line in lines {
        let _: SecureAggregationEvent = serde_json::from_str(line).unwrap();
    }
    let _ = std::fs::remove_file(&path);
}

#[test]
fn bonawitz_engine_tampered_active_survivor_b_share_fails_polynomial_consistency() {
    let fixture = BonawitzFixture::new("bonawitz-b-tamper", 7, 4, DEFAULT_FIELD_MODULUS);
    let (mut transcript, _) = fixture.build_transcript(&[], &[], &[], &[], &[], 501);
    // All 7 peers unmasked (7 > threshold 5); corrupting peer 6's b_0 share and
    // leaving or forging fails closed with zero aggregate.
    transcript.unmasking_shares[6]
        .survivor_self_mask_shares
        .get_mut(&fixture.ids[0])
        .unwrap()
        .y[0] ^= 0x55;
    assert_rejected(fixture.round.run_bonawitz_authenticated(
        &fixture.identities,
        &transcript,
        true,
    ));
}

#[test]
fn bonawitz_engine_replayed_unmasking_shares_from_other_round_rejected() {
    let fx_a = BonawitzFixture::new("bonawitz-round-a", 7, 4, DEFAULT_FIELD_MODULUS);
    let fx_b = BonawitzFixture::new("bonawitz-round-b", 7, 4, DEFAULT_FIELD_MODULUS);
    let (mut tx_a, _) = fx_a.build_transcript(&[], &[], &[], &[], &[], 502);
    let (tx_b, _) = fx_b.build_transcript(&[], &[], &[], &[], &[], 503);
    tx_a.unmasking_shares = tx_b.unmasking_shares;
    assert_rejected(
        fx_a.round
            .run_bonawitz_authenticated(&fx_a.identities, &tx_a, true),
    );
}

#[test]
fn bonawitz_engine_replayed_consistency_acks_from_other_round_rejected() {
    let fx_a = BonawitzFixture::new("bonawitz-ack-a", 7, 4, DEFAULT_FIELD_MODULUS);
    let fx_b = BonawitzFixture::new("bonawitz-ack-b", 7, 4, DEFAULT_FIELD_MODULUS);
    let (mut tx_a, _) = fx_a.build_transcript(&[], &[], &[], &[], &[], 504);
    let (tx_b, _) = fx_b.build_transcript(&[], &[], &[], &[], &[], 505);
    tx_a.consistency_acks = tx_b.consistency_acks;
    assert_rejected(
        fx_a.round
            .run_bonawitz_authenticated(&fx_a.identities, &tx_a, true),
    );
}

#[test]
fn bonawitz_engine_all_zero_vectors_round_trip_all_fleet_sizes() {
    for n in [3usize, 7, 25] {
        let mut fixture =
            BonawitzFixture::new(&format!("bonawitz-zeros-{n}"), n, 5, DEFAULT_FIELD_MODULUS);
        for vec in fixture.inputs.values_mut() {
            vec.fill(0);
        }
        let (tx, _) = fixture.build_transcript(&[], &[], &[], &[], &[], 600 + n as u64);
        let outcome = fixture
            .round
            .run_bonawitz_authenticated(&fixture.identities, &tx, false);
        assert_eq!(outcome.aggregate(), Some(&[0, 0, 0, 0, 0][..]));
    }
}

#[test]
fn bonawitz_engine_single_dimension_and_deterministic_across_rng_seeds() {
    let fixture = BonawitzFixture::new("bonawitz-det", 7, 1, DEFAULT_FIELD_MODULUS);
    let (tx1, s1) = fixture.build_transcript(&[], &[], &[3], &[], &[], 701);
    let (tx2, s2) = fixture.build_transcript(&[], &[], &[3], &[], &[], 999_701);
    assert_eq!(s1, s2);
    let o1 = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &tx1, true);
    let o2 = fixture
        .round
        .run_bonawitz_authenticated(&fixture.identities, &tx2, true);
    assert_eq!(o1.aggregate(), o2.aggregate());
    assert_eq!(o1.aggregate(), Some(fixture.expected_sum(&s1).as_slice()));
}

#[test]
fn bonawitz_engine_rogue_signed_split_view_equivocation_rejected_by_honest_peers() {
    let fixture = BonawitzFixture::new("bonawitz-rogue-equiv", 7, 4, DEFAULT_FIELD_MODULUS);
    let cfg = fixture
        .round
        .bonawitz_configuration(&fixture.identities, None)
        .unwrap();
    let mut coord = BonawitzCoordinator::new(cfg.clone());
    let mut rng = StdRng::seed_from_u64(801);

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &cfg,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )
        .unwrap();
        anns.push(p.announcement().clone());
        r0_peers.insert(id.clone(), p);
    }
    let roster = coord.accept_round0_announcements(&anns).unwrap();
    let mut r1_peers = BTreeMap::new();
    let mut pkgs = Vec::new();
    for (id, p) in r0_peers {
        let (p1, pkg) = p.advance_to_round1(&roster, &mut rng).unwrap();
        pkgs.push(pkg);
        r1_peers.insert(id, p1);
    }
    let forwarded = coord.accept_round1_share_packages(&pkgs).unwrap();
    let mut r2_peers = BTreeMap::new();
    let mut masked_inputs = Vec::new();
    for (id, p) in r1_peers {
        let (p2, msg) = p
            .submit_masked_input(&forwarded, &fixture.inputs[&id])
            .unwrap();
        masked_inputs.push(msg);
        r2_peers.insert(id, p2);
    }
    let _u3_full = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();

    // Malicious coordinator feeds conflicting U3 views to honest peers:
    // view_a excludes peer 6; view_b excludes peer 0.
    // Because t = 5 and n = 7, any two 5-peer views overlap by >= 3 > k = 2 peers!
    let view_a: BTreeSet<ParticipantId> = fixture.ids[0..6].iter().cloned().collect();
    let view_b: BTreeSet<ParticipantId> = fixture.ids[1..7].iter().cloned().collect();

    let (p0, ack0) = r2_peers
        .remove(&fixture.ids[0])
        .unwrap()
        .sign_survivor_set(&view_a)
        .unwrap();
    let (_p1, ack1) = r2_peers
        .remove(&fixture.ids[1])
        .unwrap()
        .sign_survivor_set(&view_a)
        .unwrap();
    let (_p2, ack2) = r2_peers
        .remove(&fixture.ids[2])
        .unwrap()
        .sign_survivor_set(&view_a)
        .unwrap();
    let (_p3, ack3) = r2_peers
        .remove(&fixture.ids[3])
        .unwrap()
        .sign_survivor_set(&view_a)
        .unwrap();
    let (_p4, ack4) = r2_peers
        .remove(&fixture.ids[4])
        .unwrap()
        .sign_survivor_set(&view_b)
        .unwrap();
    let (_p5, ack5) = r2_peers
        .remove(&fixture.ids[5])
        .unwrap()
        .sign_survivor_set(&view_b)
        .unwrap();
    let (p6, ack6) = r2_peers
        .remove(&fixture.ids[6])
        .unwrap()
        .sign_survivor_set(&view_b)
        .unwrap();

    // Neither view reaches threshold t = 5 independently, AND mixing validly
    // signed acks for conflicting U3 sets triggers explicit split-view
    // equivocation detection!
    assert!(
        p0.produce_unmasking_shares(&[ack0, ack1, ack2, ack3, ack4.clone()])
            .is_err()
    );
    assert!(p6.produce_unmasking_shares(&[ack4, ack5, ack6]).is_err());
}
