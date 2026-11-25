use super::*;
use rand::SeedableRng;
use rand::rngs::StdRng;

struct FleetFixture {
    config: BonawitzRoundConfig,
    ids: Vec<ParticipantId>,
    signing_keys: BTreeMap<ParticipantId, SigningKey>,
}

impl FleetFixture {
    fn new(
        session: &str,
        count: usize,
        threshold: usize,
        dimension: usize,
        modulus: u64,
        seed: u64,
    ) -> Self {
        let mut rng = StdRng::seed_from_u64(seed);
        let mut ids = Vec::with_capacity(count);
        let mut signing_keys = BTreeMap::new();
        let mut identities = BTreeMap::new();
        for idx in 0..count {
            let id = ParticipantId::new(format!("peer-{idx:02}"));
            let mut key_bytes = [0u8; 32];
            rng.fill_bytes(&mut key_bytes);
            let sk = SigningKey::from_bytes(&key_bytes);
            identities.insert(id.clone(), sk.verifying_key().to_bytes());
            signing_keys.insert(id.clone(), sk);
            ids.push(id);
        }
        let config =
            BonawitzRoundConfig::new(session.into(), identities, threshold, dimension, modulus)
                .unwrap();
        Self {
            config,
            ids,
            signing_keys,
        }
    }

    fn expected_sum(
        &self,
        inputs: &BTreeMap<ParticipantId, Vec<i64>>,
        survivors: &BTreeSet<ParticipantId>,
    ) -> Vec<i64> {
        let modulus = i128::from(self.config.field_modulus());
        let mut sum = vec![0i128; self.config.dimension()];
        for id in survivors {
            for (slot, &val) in sum.iter_mut().zip(inputs[id].iter()) {
                *slot = (*slot + i128::from(val)).rem_euclid(modulus);
            }
        }
        sum.into_iter().map(|v| v as i64).collect()
    }
}

/// Run a full Bonawitz round with optional scripted dropouts at each round.
fn run_round_with_dropouts(
    fixture: &FleetFixture,
    inputs: &BTreeMap<ParticipantId, Vec<i64>>,
    drop_r0: &[usize],
    drop_r1: &[usize],
    drop_r2: &[usize],
    drop_r4: &[usize],
    seed: u64,
) -> Result<BonawitzAggregationOutput> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut announcements = Vec::new();
    for (idx, id) in fixture.ids.iter().enumerate() {
        if drop_r0.contains(&idx) {
            continue;
        }
        let peer = BonawitzRound0Participant::new(
            &fixture.config,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )?;
        announcements.push(peer.announcement().clone());
        r0_peers.insert(id.clone(), peer);
    }

    let roster = coord.accept_round0_announcements(&announcements)?;

    let mut r1_peers = BTreeMap::new();
    let mut share_packages = Vec::new();
    for (idx, id) in fixture.ids.iter().enumerate() {
        let Some(peer) = r0_peers.remove(id) else {
            continue;
        };
        if drop_r1.contains(&idx) {
            continue;
        }
        let (p1, pkg) = peer.advance_to_round1(&roster, &mut rng)?;
        share_packages.push(pkg);
        r1_peers.insert(id.clone(), p1);
    }

    let forwarded_packages = coord.accept_round1_share_packages(&share_packages)?;

    let mut r2_peers = BTreeMap::new();
    let mut masked_inputs = Vec::new();
    for (idx, id) in fixture.ids.iter().enumerate() {
        let Some(peer) = r1_peers.remove(id) else {
            continue;
        };
        if drop_r2.contains(&idx) {
            continue;
        }
        let (p2, masked) = peer.submit_masked_input(&forwarded_packages, &inputs[id])?;
        masked_inputs.push(masked);
        r2_peers.insert(id.clone(), p2);
    }

    let u3_set = coord.accept_round2_masked_inputs(&masked_inputs)?;

    let mut r3_peers = BTreeMap::new();
    let mut acks = Vec::new();
    for (id, peer) in r2_peers {
        let (p3, ack) = peer.sign_survivor_set(&u3_set)?;
        acks.push(ack);
        r3_peers.insert(id, p3);
    }

    let verified_acks = coord.accept_round3_consistency_acks(&acks)?;

    let mut unmasking = Vec::new();
    for (idx, id) in fixture.ids.iter().enumerate() {
        let Some(peer) = r3_peers.remove(id) else {
            continue;
        };
        if drop_r4.contains(&idx) {
            continue;
        }
        unmasking.push(peer.produce_unmasking_shares(&verified_acks)?);
    }

    coord.finalize(&unmasking)
}

fn make_inputs(fixture: &FleetFixture, seed: u64) -> BTreeMap<ParticipantId, Vec<i64>> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut map = BTreeMap::new();
    for (idx, id) in fixture.ids.iter().enumerate() {
        let mut vec = Vec::with_capacity(fixture.config.dimension());
        for d in 0..fixture.config.dimension() {
            let base = (rng.next_u64() % 10_000) as i64 - 5_000;
            vec.push(base + (idx as i64) * 17 + (d as i64) * 3);
        }
        map.insert(id.clone(), vec);
    }
    map
}

#[test]
fn bonawitz_n3_t2_complete_roster_exact_sum() {
    let fixture = FleetFixture::new("s-n3", 3, 2, 8, 2_147_483_647, 1);
    let inputs = make_inputs(&fixture, 101);
    let out = run_round_with_dropouts(&fixture, &inputs, &[], &[], &[], &[], 201).unwrap();
    assert_eq!(out.survivors.len(), 3);
    assert!(out.dropped_after_round1.is_empty());
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_n7_t5_zero_dropouts_exact_sum() {
    let fixture = FleetFixture::new("s-n7", 7, 5, 16, 2_147_483_647, 2);
    let inputs = make_inputs(&fixture, 102);
    let out = run_round_with_dropouts(&fixture, &inputs, &[], &[], &[], &[], 202).unwrap();
    assert_eq!(out.survivors.len(), 7);
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_n25_t17_with_dropouts_at_every_round_recovers_exact_sum() {
    let fixture = FleetFixture::new("s-n25", 25, 17, 12, 2_147_483_647, 3);
    let inputs = make_inputs(&fixture, 103);
    // Drop 2 in R0, 2 in R1, 2 in R2 (need s_w^SK recovery), 2 in R4 (need b_w recovery)
    // => 25 - 8 = 17 == threshold survivors in R4!
    let out = run_round_with_dropouts(&fixture, &inputs, &[0, 1], &[2, 3], &[4, 5], &[6, 7], 203)
        .unwrap();
    assert_eq!(out.u1_count, 23);
    assert_eq!(out.u2_count, 21);
    assert_eq!(out.survivors.len(), 19);
    assert_eq!(out.dropped_after_round1.len(), 2);
    assert_eq!(out.unmasking_contributors.len(), 17);
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_n5_t3_two_round2_dropouts_recover_exact_sum() {
    let fixture = FleetFixture::new("s-drop-r2", 5, 3, 10, 2_147_483_647, 4);
    let inputs = make_inputs(&fixture, 104);
    let out = run_round_with_dropouts(&fixture, &inputs, &[], &[], &[1, 3], &[], 204).unwrap();
    assert_eq!(out.survivors.len(), 3);
    assert_eq!(out.dropped_after_round1.len(), 2);
    assert!(out.dropped_after_round1.contains(&fixture.ids[1]));
    assert!(out.dropped_after_round1.contains(&fixture.ids[3]));
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_n5_t3_round4_straggler_dropout_still_includes_submitted_contribution() {
    let fixture = FleetFixture::new("s-drop-r4", 5, 3, 6, 2_147_483_647, 5);
    let inputs = make_inputs(&fixture, 105);
    // Peers 0 and 4 submit masked inputs in R2 (so they are in U3), then drop before R4.
    // Remaining 3 peers reconstruct b_0 and b_4 so all 5 inputs are summed accurately!
    let out = run_round_with_dropouts(&fixture, &inputs, &[], &[], &[], &[0, 4], 205).unwrap();
    assert_eq!(out.survivors.len(), 5);
    assert_eq!(out.unmasking_contributors.len(), 3);
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_near_i64_max_modulus_and_negative_inputs_are_exact() {
    let modulus = i64::MAX as u64;
    let fixture = FleetFixture::new("s-big-mod", 5, 3, 4, modulus, 6);
    let mut inputs = BTreeMap::new();
    inputs.insert(fixture.ids[0].clone(), vec![i64::MAX - 5, -1, 0, 12345]);
    inputs.insert(fixture.ids[1].clone(), vec![10, -2, i64::MAX - 1, -12345]);
    inputs.insert(fixture.ids[2].clone(), vec![i64::MAX - 2, 3, 1, 7]);
    inputs.insert(fixture.ids[3].clone(), vec![-100, 100, -50, 50]);
    inputs.insert(fixture.ids[4].clone(), vec![42, -42, 99, -99]);

    let out = run_round_with_dropouts(&fixture, &inputs, &[], &[], &[3], &[], 206).unwrap();
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_aborts_fail_closed_below_threshold_at_every_round() {
    let fixture = FleetFixture::new("s-below", 5, 3, 4, 2_147_483_647, 7);
    let inputs = make_inputs(&fixture, 107);

    // 3 dropouts in R0 leaves 2 < 3
    assert_eq!(
        run_round_with_dropouts(&fixture, &inputs, &[0, 1, 2], &[], &[], &[], 207).unwrap_err(),
        SecureAggregationError::InsufficientParticipants
    );
    // 3 dropouts in R1 leaves 2 < 3
    assert_eq!(
        run_round_with_dropouts(&fixture, &inputs, &[], &[0, 1, 2], &[], &[], 208).unwrap_err(),
        SecureAggregationError::InsufficientParticipants
    );
    // 3 dropouts in R2 leaves 2 < 3
    assert_eq!(
        run_round_with_dropouts(&fixture, &inputs, &[], &[], &[0, 1, 2], &[], 209).unwrap_err(),
        SecureAggregationError::InsufficientContributions
    );
    // 3 dropouts in R4 leaves 2 < 3
    assert_eq!(
        run_round_with_dropouts(&fixture, &inputs, &[], &[], &[], &[0, 1, 2], 210).unwrap_err(),
        SecureAggregationError::InsufficientContributions
    );
}

#[test]
fn bonawitz_refuses_split_view_equivocation_attack_in_round3() {
    let fixture = FleetFixture::new("s-equiv", 5, 3, 4, 2_147_483_647, 8);
    let inputs = make_inputs(&fixture, 108);
    let mut rng = StdRng::seed_from_u64(211);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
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
    for (id, p) in r1_peers {
        let (p2, _) = p.submit_masked_input(&forwarded, &inputs[&id]).unwrap();
        r2_peers.insert(id, p2);
    }

    // Malicious coordinator attempts split-view equivocation: tells peers 0,1,2
    // that peer 4 dropped (view_a = {0,1,2,3}), and tells peers 3,4 that peer 0
    // dropped (view_b = {1,2,3,4}) to trick one group into revealing s_0^SK
    // while keeping y_0!
    let view_a: BTreeSet<ParticipantId> = fixture.ids[0..4].iter().cloned().collect();
    let view_b: BTreeSet<ParticipantId> = fixture.ids[1..5].iter().cloned().collect();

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
    let (_p3, ack3) = r2_peers
        .remove(&fixture.ids[3])
        .unwrap()
        .sign_survivor_set(&view_b)
        .unwrap();
    let (_p4, ack4) = r2_peers
        .remove(&fixture.ids[4])
        .unwrap()
        .sign_survivor_set(&view_b)
        .unwrap();

    // Feeding mixed acks fails closed with equivocation detection!
    let mixed = vec![ack0.clone(), ack1.clone(), ack3];
    assert!(matches!(
        p0.produce_unmasking_shares(&mixed),
        Err(SecureAggregationError::ProtocolViolation(msg)) if msg.contains("equivocation")
    ));

    // Only 2 acks for view_b also fails closed (< threshold = 3).
    let (p2, _ack2) = r2_peers
        .remove(&fixture.ids[2])
        .unwrap()
        .sign_survivor_set(&view_b)
        .unwrap();
    assert_eq!(
        p2.produce_unmasking_shares(&[ack4]).unwrap_err(),
        SecureAggregationError::InsufficientParticipants
    );
}

#[test]
fn bonawitz_coordinator_view_never_receives_active_peer_mask_key_shares() {
    let fixture = FleetFixture::new("s-privacy", 5, 3, 6, 2_147_483_647, 9);
    let inputs = make_inputs(&fixture, 109);
    let mut rng = StdRng::seed_from_u64(212);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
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
    // Peer 4 drops after Round 1. Peers 0..4 survive.
    for (idx, id) in fixture.ids.iter().enumerate() {
        let peer = r1_peers.remove(id).unwrap();
        if idx == 4 {
            continue;
        }
        let (p2, masked) = peer.submit_masked_input(&forwarded, &inputs[id]).unwrap();
        masked_inputs.push(masked);
        r2_peers.insert(id.clone(), p2);
    }
    let u3_set = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();

    let mut r3_peers = BTreeMap::new();
    let mut acks = Vec::new();
    for (id, peer) in r2_peers {
        let (p3, ack) = peer.sign_survivor_set(&u3_set).unwrap();
        acks.push(ack);
        r3_peers.insert(id, p3);
    }
    let verified_acks = coord.accept_round3_consistency_acks(&acks).unwrap();

    let mut unmasking = Vec::new();
    for (_, peer) in r3_peers {
        unmasking.push(peer.produce_unmasking_shares(&verified_acks).unwrap());
    }

    // Planted coordinator individual-recovery audit:
    // 1. No active survivor in U3 ever has an s_sk share in any unmasking message.
    for msg in &unmasking {
        for active in &u3_set {
            assert!(
                !msg.dropout_mask_key_shares.contains_key(active),
                "active survivor {active:?} mask key share must never be disclosed"
            );
        }
        // 2. Dropped peer 4 never has a b_4 self-mask share disclosed.
        assert!(!msg.survivor_self_mask_shares.contains_key(&fixture.ids[4]));
    }

    // 3. Even if the coordinator strips b_0 from y_0, y_0 - PRG(b_0) is still
    //    masked by pairwise masks with honest peers 1, 2, 3 and does NOT equal x_0!
    let b0_shares: Vec<ShamirShare> = unmasking
        .iter()
        .map(|m| m.survivor_self_mask_shares[&fixture.ids[0]].clone())
        .collect();
    let b0 = reconstruct_secret(&b0_shares, 3).unwrap();
    let mut b0_arr = [0u8; 32];
    b0_arr.copy_from_slice(&b0);
    let self_mask_0 = expand_self_mask(
        &roster.u1_binding,
        &fixture.ids[0],
        &b0_arr,
        fixture.config.dimension(),
        fixture.config.field_modulus(),
    )
    .unwrap();
    let modulus = i128::from(fixture.config.field_modulus());
    let y0_without_self_mask: Vec<i64> = masked_inputs[0]
        .masked_values
        .iter()
        .zip(self_mask_0.iter())
        .map(|(&y, &m)| (i128::from(y) - i128::from(m)).rem_euclid(modulus) as i64)
        .collect();
    let x0_canonical: Vec<i64> = inputs[&fixture.ids[0]]
        .iter()
        .map(|&v| i128::from(v).rem_euclid(modulus) as i64)
        .collect();
    assert_ne!(
        y0_without_self_mask, x0_canonical,
        "stripping b_0 alone must never reveal x_0"
    );

    let out = coord.finalize(&unmasking).unwrap();
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_coordinator_rejects_corrupted_or_mismatched_unmasking_share() {
    let fixture = FleetFixture::new("s-corrupt", 5, 3, 4, 2_147_483_647, 10);
    let inputs = make_inputs(&fixture, 110);
    let mut rng = StdRng::seed_from_u64(213);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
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
    for (idx, id) in fixture.ids.iter().enumerate() {
        let peer = r1_peers.remove(id).unwrap();
        if idx == 4 {
            continue;
        }
        let (p2, masked) = peer.submit_masked_input(&forwarded, &inputs[id]).unwrap();
        masked_inputs.push(masked);
        r2_peers.insert(id.clone(), p2);
    }
    let u3 = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();
    let mut r3_peers = BTreeMap::new();
    let mut acks = Vec::new();
    for (id, peer) in r2_peers {
        let (p3, ack) = peer.sign_survivor_set(&u3).unwrap();
        acks.push(ack);
        r3_peers.insert(id, p3);
    }
    let verified_acks = coord.accept_round3_consistency_acks(&acks).unwrap();
    let mut unmasking: Vec<BonawitzUnmaskingShares> = r3_peers
        .into_values()
        .map(|p| p.produce_unmasking_shares(&verified_acks).unwrap())
        .collect();

    // Case 1: Tamper peer 3's dropout share for peer 4 and re-sign as peer 3!
    // With 4 unmasking shares and threshold 3, polynomial consistency check
    // catches the corrupted 4th share immediately!
    let mut tampered = unmasking.clone();
    let rogue_id = tampered[3].participant_id.clone();
    tampered[3]
        .dropout_mask_key_shares
        .get_mut(&fixture.ids[4])
        .unwrap()
        .y[0] ^= 0xFF;
    tampered[3].signature = fixture.signing_keys[&rogue_id]
        .sign(&tampered[3].digest())
        .to_bytes()
        .to_vec();
    let mut coord_copy = coord.clone();
    assert_eq!(
        coord_copy.finalize(&tampered).unwrap_err(),
        SecureAggregationError::InvalidShare
    );

    // Case 2a: With exactly 3 unmasking shares (threshold == 3), flipping bit 0
    // of byte 0 (a clamped X25519 scalar bit!) is still caught by canonical
    // scalar validation in finalize.
    let mut tampered_clamped = unmasking[..3].to_vec();
    let rogue_2 = tampered_clamped[2].participant_id.clone();
    tampered_clamped[2]
        .dropout_mask_key_shares
        .get_mut(&fixture.ids[4])
        .unwrap()
        .y[0] ^= 0x01;
    tampered_clamped[2].signature = fixture.signing_keys[&rogue_2]
        .sign(&tampered_clamped[2].digest())
        .to_bytes()
        .to_vec();
    let mut coord_copy2 = coord.clone();
    assert!(matches!(
        coord_copy2.finalize(&tampered_clamped),
        Err(SecureAggregationError::CryptographicError(msg)) if msg.contains("public key")
    ));

    // Case 2b: With exactly 3 unmasking shares, flipping an unclamped interior
    // byte (byte 10) fails the Round-0 `mask_pk_4` curve public-key check!
    let mut tampered_interior = unmasking[..3].to_vec();
    tampered_interior[2]
        .dropout_mask_key_shares
        .get_mut(&fixture.ids[4])
        .unwrap()
        .y[10] ^= 0x40;
    tampered_interior[2].signature = fixture.signing_keys[&rogue_2]
        .sign(&tampered_interior[2].digest())
        .to_bytes()
        .to_vec();
    let mut coord_copy3 = coord.clone();
    assert!(matches!(
        coord_copy3.finalize(&tampered_interior),
        Err(SecureAggregationError::CryptographicError(msg)) if msg.contains("public key")
    ));

    // Original untampered unmasking still succeeds cleanly!
    unmasking.truncate(3);
    let out = coord.finalize(&unmasking).unwrap();
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_rejects_tampered_encrypted_share_mac_and_forged_signatures() {
    let fixture = FleetFixture::new("s-mac", 3, 2, 4, 2_147_483_647, 11);
    let inputs = make_inputs(&fixture, 111);
    let mut rng = StdRng::seed_from_u64(214);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )
        .unwrap();
        anns.push(p.announcement().clone());
        r0_peers.insert(id.clone(), p);
    }

    // Tampered Round 0 signature is rejected.
    let mut bad_anns = anns.clone();
    bad_anns[0].mask_pk[0] ^= 1;
    assert!(matches!(
        coord.accept_round0_announcements(&bad_anns),
        Err(SecureAggregationError::CryptographicError(_))
    ));

    let roster = coord.accept_round0_announcements(&anns).unwrap();
    let mut r1_peers = BTreeMap::new();
    let mut pkgs = Vec::new();
    for (id, p) in r0_peers {
        let (p1, pkg) = p.advance_to_round1(&roster, &mut rng).unwrap();
        pkgs.push(pkg);
        r1_peers.insert(id, p1);
    }

    // Tamper ciphertext inside peer 0's share for peer 1 and re-sign as peer 0:
    // peer 1's AEAD MAC verification must fail closed!
    let mut bad_pkgs = pkgs.clone();
    bad_pkgs[0]
        .encrypted_shares
        .get_mut(&fixture.ids[1])
        .unwrap()
        .ciphertext[0] ^= 0x80;
    bad_pkgs[0].signature = fixture.signing_keys[&fixture.ids[0]]
        .sign(&bad_pkgs[0].digest())
        .to_bytes()
        .to_vec();

    let p1 = r1_peers.remove(&fixture.ids[1]).unwrap();
    assert!(matches!(
        p1.submit_masked_input(&bad_pkgs, &inputs[&fixture.ids[1]]),
        Err(SecureAggregationError::CryptographicError(msg)) if msg.contains("MAC")
    ));
}

#[test]
fn bonawitz_rejects_low_order_x25519_keys_and_invalid_configs() {
    let fixture = FleetFixture::new("s-low-order", 3, 2, 4, 2_147_483_647, 12);
    let mut rng = StdRng::seed_from_u64(215);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )
        .unwrap();
        anns.push(p.announcement().clone());
        r0_peers.insert(id.clone(), p);
    }

    // Peer 0 advertises all-zero low-order channel_pk and signs it legitimately.
    anns[0].channel_pk = [0u8; 32];
    anns[0].signature = fixture.signing_keys[&fixture.ids[0]]
        .sign(&anns[0].digest())
        .to_bytes()
        .to_vec();
    let roster = coord.accept_round0_announcements(&anns).unwrap();

    // Honest peer 1 refuses to derive a channel key against the low-order point.
    let p1 = r0_peers.remove(&fixture.ids[1]).unwrap();
    assert!(matches!(
        p1.advance_to_round1(&roster, &mut rng),
        Err(SecureAggregationError::CryptographicError(msg)) if msg.contains("Non-contributory")
    ));

    // Config validation checks.
    assert!(matches!(
        BonawitzRoundConfig::new("".into(), BTreeMap::new(), 2, 4, 100),
        Err(SecureAggregationError::ProtocolViolation(_))
    ));
    assert_eq!(
        BonawitzRoundConfig::new(
            "small".into(),
            fixture
                .signing_keys
                .iter()
                .take(2)
                .map(|(id, sk)| (id.clone(), sk.verifying_key().to_bytes()))
                .collect(),
            2,
            4,
            100,
        )
        .unwrap_err(),
        SecureAggregationError::InsufficientParticipants
    );
}

#[test]
fn bonawitz_rejects_out_of_bounds_and_wrong_dimension_masked_inputs() {
    let fixture = FleetFixture::new("s-bounds", 3, 2, 4, 1_000, 13);
    let inputs = make_inputs(&fixture, 113);
    let mut rng = StdRng::seed_from_u64(216);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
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
    let mut masked_inputs = Vec::new();
    for (id, p) in r1_peers {
        let (_p2, masked) = p.submit_masked_input(&forwarded, &inputs[&id]).unwrap();
        masked_inputs.push(masked);
    }

    // Out-of-field masked value (signed legitimately by rogue peer 0) must be rejected.
    let mut bad = masked_inputs.clone();
    bad[0].masked_values[0] = 1_000;
    bad[0].signature = fixture.signing_keys[&fixture.ids[0]]
        .sign(&bad[0].digest())
        .to_bytes()
        .to_vec();
    assert!(matches!(
        coord.accept_round2_masked_inputs(&bad),
        Err(SecureAggregationError::ProtocolViolation(msg)) if msg.contains("bounds")
    ));

    // Wrong dimension rejected.
    let mut bad_dim = masked_inputs;
    bad_dim[0].masked_values.pop();
    bad_dim[0].signature = fixture.signing_keys[&fixture.ids[0]]
        .sign(&bad_dim[0].digest())
        .to_bytes()
        .to_vec();
    assert_eq!(
        coord.accept_round2_masked_inputs(&bad_dim).unwrap_err(),
        SecureAggregationError::InvalidDimension
    );
}

#[test]
fn bonawitz_n5_t3_round3_consistency_dropout_still_recovers_exact_sum() {
    let fixture = FleetFixture::new("s-drop-r3", 5, 3, 6, 2_147_483_647, 14);
    let inputs = make_inputs(&fixture, 114);
    let mut rng = StdRng::seed_from_u64(217);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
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
        let (p2, masked) = p.submit_masked_input(&forwarded, &inputs[&id]).unwrap();
        masked_inputs.push(masked);
        r2_peers.insert(id, p2);
    }
    let u3 = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();

    // Peer 4 drops BEFORE Round 3 consistency check (never signs U3 or sends R4 shares).
    r2_peers.remove(&fixture.ids[4]);

    let mut r3_peers = BTreeMap::new();
    let mut acks = Vec::new();
    for (id, peer) in r2_peers {
        let (p3, ack) = peer.sign_survivor_set(&u3).unwrap();
        acks.push(ack);
        r3_peers.insert(id, p3);
    }
    let verified_acks = coord.accept_round3_consistency_acks(&acks).unwrap();
    let unmasking: Vec<BonawitzUnmaskingShares> = r3_peers
        .into_values()
        .map(|p| p.produce_unmasking_shares(&verified_acks).unwrap())
        .collect();

    let out = coord.finalize(&unmasking).unwrap();
    assert_eq!(out.survivors.len(), 5);
    assert_eq!(out.unmasking_contributors.len(), 4);
    assert_eq!(out.aggregate, fixture.expected_sum(&inputs, &out.survivors));
}

#[test]
fn bonawitz_rejects_low_order_mask_pk_in_round2() {
    let fixture = FleetFixture::new("s-low-mask", 3, 2, 4, 2_147_483_647, 15);
    let inputs = make_inputs(&fixture, 115);
    let mut rng = StdRng::seed_from_u64(218);
    let mut coord = BonawitzCoordinator::new(fixture.config.clone());

    let mut r0_peers = BTreeMap::new();
    let mut anns = Vec::new();
    for id in &fixture.ids {
        let p = BonawitzRound0Participant::new(
            &fixture.config,
            id.clone(),
            fixture.signing_keys[id].clone(),
            &mut rng,
        )
        .unwrap();
        anns.push(p.announcement().clone());
        r0_peers.insert(id.clone(), p);
    }

    // Peer 0 advertises Curve25519 small-subgroup point (u = 1) as mask_pk
    // while keeping a valid channel_pk so Round 1 succeeds and Round 2 must catch it.
    let mut small_order_point = [0u8; 32];
    small_order_point[0] = 1;
    anns[0].mask_pk = small_order_point;
    anns[0].signature = fixture.signing_keys[&fixture.ids[0]]
        .sign(&anns[0].digest())
        .to_bytes()
        .to_vec();
    let roster = coord.accept_round0_announcements(&anns).unwrap();

    // Advance peers 1 and 2 normally, and craft peer 0's share package directly
    // (peer 0 would reject its own announcement mismatch; simulate a rogue peer 0).
    let (p1, pkg1) = r0_peers
        .remove(&fixture.ids[1])
        .unwrap()
        .advance_to_round1(&roster, &mut rng)
        .unwrap();
    let (_p2, pkg2) = r0_peers
        .remove(&fixture.ids[2])
        .unwrap()
        .advance_to_round1(&roster, &mut rng)
        .unwrap();

    // Build a valid share package from rogue peer 0 using its real channel key.
    let rogue_p0 = r0_peers.remove(&fixture.ids[0]).unwrap();
    let mut rogue_enc = BTreeMap::new();
    for (idx, (peer_id, peer_ann)) in roster.announcements.iter().enumerate() {
        if peer_id == &fixture.ids[0] {
            continue;
        }
        let enc = seal_peer_share(
            &rogue_p0.channel_secret,
            &peer_ann.channel_pk,
            &roster.u1_binding,
            &fixture.ids[0],
            peer_id,
            (idx + 1) as u8,
            &[0x11u8; SHARE_PAYLOAD_BYTES],
        )
        .unwrap();
        rogue_enc.insert(peer_id.clone(), enc);
    }
    let mut pkg0 = BonawitzSharePackage {
        participant_id: fixture.ids[0].clone(),
        u1_binding: roster.u1_binding,
        encrypted_shares: rogue_enc,
        signature: Vec::new(),
    };
    pkg0.signature = fixture.signing_keys[&fixture.ids[0]]
        .sign(&pkg0.digest())
        .to_bytes()
        .to_vec();

    let forwarded = coord
        .accept_round1_share_packages(&[pkg0, pkg1, pkg2])
        .unwrap();
    assert!(matches!(
        p1.submit_masked_input(&forwarded, &inputs[&fixture.ids[1]]),
        Err(SecureAggregationError::CryptographicError(msg)) if msg.contains("Non-contributory")
    ));
}
