#![forbid(unsafe_code)]

//! Separate-process integration proof for Bonawitz et al. (2017) double-masking
//! threshold secure aggregation (`bd-cixqu.20.3` / `bd-cixqu.43.2`).
//!
//! Spawns genuine OS child processes (`std::env::current_exe()`) for each
//! participant so private signing keys, X25519 masking/channel secrets,
//! self-mask seeds, decrypted peer shares, and plaintext input vectors live
//! strictly in isolated child process address spaces. Only serialized public
//! wire messages cross the `stdin`/`stdout` pipe boundary to the coordinator.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use dp::ParticipantId;
use dp::bonawitz::shamir::reconstruct_secret;
use dp::bonawitz::{
    BonawitzConsistencyAck, BonawitzCoordinator, BonawitzKeyAnnouncement, BonawitzMaskedInput,
    BonawitzRound0Participant, BonawitzRoundConfig, BonawitzSharePackage, BonawitzUnmaskingShares,
    Round1Roster,
};
use dp::error::SecureAggregationError;
use ed25519_dalek::SigningKey;
use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use serde::{Deserialize, Serialize};

const WORKER_ENV_FLAG: &str = "DP_BONAWITZ_SEPARATE_PROCESS_WORKER";

/// Bootstrap config sent once over stdin to initialize an isolated participant
/// OS process (note: the parent test harness supplies the participant's own
/// seed so the test can check the final sum, while the [`BonawitzCoordinator`]
/// itself receives ONLY public wire messages).
#[derive(Debug, Serialize, Deserialize)]
struct WorkerInit {
    session_id: String,
    identities: BTreeMap<ParticipantId, [u8; 32]>,
    threshold: usize,
    dimension: usize,
    field_modulus: u64,
    my_id: ParticipantId,
    my_signing_key: [u8; 32],
    my_input: Vec<i64>,
    rng_seed: u64,
}

#[derive(Debug, Serialize, Deserialize)]
enum ParentToWorker {
    Init(WorkerInit),
    Round1Roster(Round1Roster),
    Round2Packages(Vec<BonawitzSharePackage>),
    Round3Survivors(BTreeSet<ParticipantId>),
    Round4Acks(Vec<BonawitzConsistencyAck>),
}

#[derive(Debug, Serialize, Deserialize)]
enum WorkerToParent {
    Round0Announcement(BonawitzKeyAnnouncement),
    Round1SharePackage(BonawitzSharePackage),
    Round2MaskedInput(BonawitzMaskedInput),
    Round3ConsistencyAck(BonawitzConsistencyAck),
    Round4UnmaskingShares(BonawitzUnmaskingShares),
    Error(String),
}

fn send_json<T: Serialize>(writer: &mut impl Write, value: &T) {
    let line = serde_json::to_string(value).expect("serialize wire message");
    writeln!(writer, "{line}").expect("write wire message");
    writer.flush().expect("flush wire message");
}

fn recv_json<T: for<'de> Deserialize<'de>>(reader: &mut impl BufRead) -> Option<T> {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read wire line");
    if n == 0 {
        return None;
    }
    Some(serde_json::from_str(&line).expect("deserialize wire message"))
}

/// Entry point executed inside each spawned child OS process.
///
/// When invoked normally by `cargo test` without [`WORKER_ENV_FLAG`], returns
/// immediately as a no-op.
#[test]
fn bonawitz_worker_process_entry() {
    if std::env::var_os(WORKER_ENV_FLAG).is_none() {
        return;
    }
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = stdout.lock();

    let Some(ParentToWorker::Init(init)) = recv_json(&mut reader) else {
        return;
    };
    let config = BonawitzRoundConfig::new(
        init.session_id,
        init.identities,
        init.threshold,
        init.dimension,
        init.field_modulus,
    )
    .expect("valid worker config");
    let mut rng = StdRng::seed_from_u64(init.rng_seed);
    let signing_key = SigningKey::from_bytes(&init.my_signing_key);

    // Round 0
    let p0 = match BonawitzRound0Participant::new(&config, init.my_id, signing_key, &mut rng) {
        Ok(p) => p,
        Err(err) => {
            send_json(&mut writer, &WorkerToParent::Error(err.to_string()));
            return;
        }
    };
    send_json(
        &mut writer,
        &WorkerToParent::Round0Announcement(p0.announcement().clone()),
    );

    // Round 1
    let Some(ParentToWorker::Round1Roster(roster)) = recv_json(&mut reader) else {
        return;
    };
    let (p1, pkg) = match p0.advance_to_round1(&roster, &mut rng) {
        Ok(pair) => pair,
        Err(err) => {
            send_json(&mut writer, &WorkerToParent::Error(err.to_string()));
            return;
        }
    };
    send_json(&mut writer, &WorkerToParent::Round1SharePackage(pkg));

    // Round 2
    let Some(ParentToWorker::Round2Packages(packages)) = recv_json(&mut reader) else {
        return;
    };
    let (p2, masked) = match p1.submit_masked_input(&packages, &init.my_input) {
        Ok(pair) => pair,
        Err(err) => {
            send_json(&mut writer, &WorkerToParent::Error(err.to_string()));
            return;
        }
    };
    send_json(&mut writer, &WorkerToParent::Round2MaskedInput(masked));

    // Round 3
    let Some(ParentToWorker::Round3Survivors(u3)) = recv_json(&mut reader) else {
        return;
    };
    let (p3, ack) = match p2.sign_survivor_set(&u3) {
        Ok(pair) => pair,
        Err(err) => {
            send_json(&mut writer, &WorkerToParent::Error(err.to_string()));
            return;
        }
    };
    send_json(&mut writer, &WorkerToParent::Round3ConsistencyAck(ack));

    // Round 4
    let Some(ParentToWorker::Round4Acks(acks)) = recv_json(&mut reader) else {
        return;
    };
    match p3.produce_unmasking_shares(&acks) {
        Ok(shares) => send_json(&mut writer, &WorkerToParent::Round4UnmaskingShares(shares)),
        Err(err) => send_json(&mut writer, &WorkerToParent::Error(err.to_string())),
    }
}

struct SpawnedPeer {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

impl SpawnedPeer {
    fn spawn(init: WorkerInit) -> Self {
        let exe = std::env::current_exe().expect("current test binary path");
        let mut child = Command::new(exe)
            .arg("--exact")
            .arg("bonawitz_worker_process_entry")
            .arg("--nocapture")
            .arg("--quiet")
            .env(WORKER_ENV_FLAG, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn separate participant OS process");
        let mut stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        send_json(&mut stdin, &ParentToWorker::Init(init));
        Self {
            child,
            stdin: Some(stdin),
            stdout,
        }
    }

    fn send(&mut self, msg: &ParentToWorker) {
        let stdin = self.stdin.as_mut().expect("worker stdin open");
        send_json(stdin, msg);
    }

    fn recv(&mut self) -> WorkerToParent {
        // Skip any Rust test-harness banner lines before the JSON wire object.
        loop {
            let mut line = String::new();
            let n = self
                .stdout
                .read_line(&mut line)
                .expect("read worker stdout");
            assert!(n > 0, "worker process exited before sending wire message");
            let trimmed = line.trim();
            if trimmed.starts_with('{') {
                return serde_json::from_str(trimmed).expect("parse worker JSON message");
            }
        }
    }

    fn terminate(mut self) {
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

impl Drop for SpawnedPeer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

struct SeparateProcessFleet {
    config: BonawitzRoundConfig,
    identities: BTreeMap<ParticipantId, [u8; 32]>,
    ids: Vec<ParticipantId>,
    signing_key_bytes: BTreeMap<ParticipantId, [u8; 32]>,
    inputs: BTreeMap<ParticipantId, Vec<i64>>,
}

impl SeparateProcessFleet {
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
        let mut identities = BTreeMap::new();
        let mut signing_key_bytes = BTreeMap::new();
        let mut inputs = BTreeMap::new();

        for idx in 0..count {
            let id = ParticipantId::new(format!("proc-peer-{idx:02}"));
            let mut sk_bytes = [0u8; 32];
            rng.fill_bytes(&mut sk_bytes);
            let sk = SigningKey::from_bytes(&sk_bytes);
            identities.insert(id.clone(), sk.verifying_key().to_bytes());
            signing_key_bytes.insert(id.clone(), sk_bytes);

            let mut vec = Vec::with_capacity(dimension);
            for d in 0..dimension {
                vec.push(((rng.next_u64() % 50_000) as i64) - 25_000 + (d as i64));
            }
            inputs.insert(id.clone(), vec);
            ids.push(id);
        }

        let config = BonawitzRoundConfig::new(
            session.into(),
            identities.clone(),
            threshold,
            dimension,
            modulus,
        )
        .unwrap();
        Self {
            config,
            identities,
            ids,
            signing_key_bytes,
            inputs,
        }
    }

    fn spawn_all(&self, seed_base: u64) -> BTreeMap<ParticipantId, SpawnedPeer> {
        let mut peers = BTreeMap::new();
        for (idx, id) in self.ids.iter().enumerate() {
            let worker = SpawnedPeer::spawn(WorkerInit {
                session_id: self.config.session_id().to_string(),
                identities: self.identities.clone(),
                threshold: self.config.threshold(),
                dimension: self.config.dimension(),
                field_modulus: self.config.field_modulus(),
                my_id: id.clone(),
                my_signing_key: self.signing_key_bytes[id],
                my_input: self.inputs[id].clone(),
                rng_seed: seed_base + idx as u64,
            });
            peers.insert(id.clone(), worker);
        }
        peers
    }

    fn expected_sum(&self, survivors: &BTreeSet<ParticipantId>) -> Vec<i64> {
        let modulus = i128::from(self.config.field_modulus());
        let mut sum = vec![0i128; self.config.dimension()];
        for id in survivors {
            for (slot, &val) in sum.iter_mut().zip(self.inputs[id].iter()) {
                *slot = (*slot + i128::from(val)).rem_euclid(modulus);
            }
        }
        sum.into_iter().map(|v| v as i64).collect()
    }
}

#[test]
fn separate_process_n5_t3_zero_dropouts_exact_sum_and_non_disclosure() {
    let fleet = SeparateProcessFleet::new("proc-n5-full", 5, 3, 8, 2_147_483_647, 5001);
    let mut peers = fleet.spawn_all(6000);
    let mut coord = BonawitzCoordinator::new(fleet.config.clone());

    // Round 0: collect signed announcements from 5 separate OS processes.
    let mut anns = Vec::new();
    for peer in peers.values_mut() {
        match peer.recv() {
            WorkerToParent::Round0Announcement(ann) => anns.push(ann),
            other => panic!("unexpected round 0 message: {other:?}"),
        }
    }
    let roster = coord.accept_round0_announcements(&anns).unwrap();

    // Round 1: distribute roster and collect encrypted share packages.
    let mut pkgs = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round1Roster(roster.clone()));
        match peer.recv() {
            WorkerToParent::Round1SharePackage(pkg) => pkgs.push(pkg),
            other => panic!("unexpected round 1 message: {other:?}"),
        }
    }
    let forwarded = coord.accept_round1_share_packages(&pkgs).unwrap();

    // Round 2: collect double-masked inputs.
    let mut masked_inputs = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round2Packages(forwarded.clone()));
        match peer.recv() {
            WorkerToParent::Round2MaskedInput(msg) => masked_inputs.push(msg),
            other => panic!("unexpected round 2 message: {other:?}"),
        }
    }
    let u3 = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();

    // Round 3: active consistency check.
    let mut acks = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round3Survivors(u3.clone()));
        match peer.recv() {
            WorkerToParent::Round3ConsistencyAck(ack) => acks.push(ack),
            other => panic!("unexpected round 3 message: {other:?}"),
        }
    }
    let verified_acks = coord.accept_round3_consistency_acks(&acks).unwrap();

    // Round 4: unmasking shares (ONLY b_v shares; ZERO s_v^SK shares).
    let mut unmasking = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round4Acks(verified_acks.clone()));
        match peer.recv() {
            WorkerToParent::Round4UnmaskingShares(shares) => unmasking.push(shares),
            other => panic!("unexpected round 4 message: {other:?}"),
        }
    }
    for (_, peer) in peers {
        peer.terminate();
    }

    // Coordinator-view non-disclosure check: ZERO s_sk shares disclosed for any peer.
    for pkg in &unmasking {
        assert!(pkg.dropout_mask_key_shares.is_empty());
        assert_eq!(pkg.survivor_self_mask_shares.len(), 5);
    }

    // No masked contribution equals the canonical plaintext input.
    let modulus = i128::from(fleet.config.field_modulus());
    for msg in &masked_inputs {
        let canonical: Vec<i64> = fleet.inputs[&msg.participant_id]
            .iter()
            .map(|&v| i128::from(v).rem_euclid(modulus) as i64)
            .collect();
        assert_ne!(msg.masked_values, canonical);
    }

    let out = coord.finalize(&unmasking).unwrap();
    assert_eq!(out.survivors.len(), 5);
    assert_eq!(out.aggregate, fleet.expected_sum(&out.survivors));
}

#[test]
fn separate_process_n5_t3_multi_round_dropouts_recover_exact_sum() {
    let fleet = SeparateProcessFleet::new("proc-n5-drop", 5, 3, 10, 2_147_483_647, 5002);
    let mut peers = fleet.spawn_all(7000);
    let mut coord = BonawitzCoordinator::new(fleet.config.clone());

    let mut anns = Vec::new();
    for peer in peers.values_mut() {
        let WorkerToParent::Round0Announcement(ann) = peer.recv() else {
            panic!("expected Round0Announcement");
        };
        anns.push(ann);
    }
    let roster = coord.accept_round0_announcements(&anns).unwrap();

    let mut pkgs = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round1Roster(roster.clone()));
        let WorkerToParent::Round1SharePackage(pkg) = peer.recv() else {
            panic!("expected Round1SharePackage");
        };
        pkgs.push(pkg);
    }
    let forwarded = coord.accept_round1_share_packages(&pkgs).unwrap();

    // Terminate peer 1 BEFORE Round 2 (orphans pairwise masks => requires Shamir s_1^SK recovery).
    peers.remove(&fleet.ids[1]).unwrap().terminate();

    let mut masked_inputs = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round2Packages(forwarded.clone()));
        let WorkerToParent::Round2MaskedInput(msg) = peer.recv() else {
            panic!("expected Round2MaskedInput");
        };
        masked_inputs.push(msg);
    }
    let u3 = coord.accept_round2_masked_inputs(&masked_inputs).unwrap();
    assert_eq!(u3.len(), 4);
    assert!(!u3.contains(&fleet.ids[1]));

    let mut acks = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round3Survivors(u3.clone()));
        let WorkerToParent::Round3ConsistencyAck(ack) = peer.recv() else {
            panic!("expected Round3ConsistencyAck");
        };
        acks.push(ack);
    }
    let verified_acks = coord.accept_round3_consistency_acks(&acks).unwrap();

    // Terminate peer 3 AFTER Round 3 / BEFORE Round 4 (its masked input y_3 is in U3,
    // and the remaining 3 OS processes reconstruct b_3 + s_1^SK cleanly!).
    peers.remove(&fleet.ids[3]).unwrap().terminate();

    let mut unmasking = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round4Acks(verified_acks.clone()));
        let WorkerToParent::Round4UnmaskingShares(shares) = peer.recv() else {
            panic!("expected Round4UnmaskingShares");
        };
        unmasking.push(shares);
    }
    for (_, peer) in peers {
        peer.terminate();
    }

    // Sub-threshold collusion proof using REAL unmasking shares from separate OS processes:
    // Even if 2 peers (`< threshold = 3`) pool their real Round-4 Shamir shares
    // for a dropped peer's `s_w^SK`, `reconstruct_secret` fails closed!
    let two_real_dropout_shares: Vec<_> = unmasking
        .iter()
        .take(2)
        .map(|pkg| pkg.dropout_mask_key_shares[&fleet.ids[1]].clone())
        .collect();
    assert_eq!(
        reconstruct_secret(&two_real_dropout_shares, fleet.config.threshold()).unwrap_err(),
        SecureAggregationError::InsufficientContributions
    );
    // And 2 real survivor `b_0` shares (`< threshold = 3`) also fail closed!
    let two_real_self_mask_shares: Vec<_> = unmasking
        .iter()
        .take(2)
        .map(|pkg| pkg.survivor_self_mask_shares[&fleet.ids[0]].clone())
        .collect();
    assert_eq!(
        reconstruct_secret(&two_real_self_mask_shares, fleet.config.threshold()).unwrap_err(),
        SecureAggregationError::InsufficientContributions
    );

    let out = coord.finalize(&unmasking).unwrap();
    assert_eq!(out.survivors.len(), 4);
    assert_eq!(
        out.dropped_after_round1,
        BTreeSet::from([fleet.ids[1].clone()])
    );
    assert_eq!(out.unmasking_contributors.len(), 3);
    assert_eq!(out.aggregate, fleet.expected_sum(&out.survivors));
}

#[test]
fn separate_process_split_view_equivocation_and_subthreshold_collusion_are_defeated() {
    let fleet = SeparateProcessFleet::new("proc-n5-attack", 5, 3, 6, 2_147_483_647, 5003);
    let mut peers = fleet.spawn_all(8000);
    let mut coord = BonawitzCoordinator::new(fleet.config.clone());

    let mut anns = Vec::new();
    for peer in peers.values_mut() {
        let WorkerToParent::Round0Announcement(ann) = peer.recv() else {
            panic!("expected Round0Announcement");
        };
        anns.push(ann);
    }
    let roster = coord.accept_round0_announcements(&anns).unwrap();

    let mut pkgs = Vec::new();
    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round1Roster(roster.clone()));
        let WorkerToParent::Round1SharePackage(pkg) = peer.recv() else {
            panic!("expected Round1SharePackage");
        };
        pkgs.push(pkg);
    }
    let forwarded = coord.accept_round1_share_packages(&pkgs).unwrap();

    for peer in peers.values_mut() {
        peer.send(&ParentToWorker::Round2Packages(forwarded.clone()));
        let WorkerToParent::Round2MaskedInput(_) = peer.recv() else {
            panic!("expected Round2MaskedInput");
        };
    }

    // Planted split-view equivocation attack across separate OS processes:
    // Coordinator tells peers {0, 1} that U3 = {0,1,2,3} (claiming 4 dropped),
    // and tells peers {2, 3, 4} that U3 = {1,2,3,4} (claiming 0 dropped).
    let view_a: BTreeSet<ParticipantId> = fleet.ids[0..4].iter().cloned().collect();
    let view_b: BTreeSet<ParticipantId> = fleet.ids[1..5].iter().cloned().collect();

    let mut acks_a = Vec::new();
    let mut acks_b = Vec::new();
    for id in &fleet.ids[..2] {
        let peer = peers.get_mut(id).unwrap();
        peer.send(&ParentToWorker::Round3Survivors(view_a.clone()));
        let WorkerToParent::Round3ConsistencyAck(ack) = peer.recv() else {
            panic!("expected ack");
        };
        acks_a.push(ack);
    }
    for id in &fleet.ids[2..5] {
        let peer = peers.get_mut(id).unwrap();
        peer.send(&ParentToWorker::Round3Survivors(view_b.clone()));
        let WorkerToParent::Round3ConsistencyAck(ack) = peer.recv() else {
            panic!("expected ack");
        };
        acks_b.push(ack);
    }

    // Peer 0 receives the 2 acks for view_a plus 1 ack for view_b => refuses!
    let mut mixed_for_p0 = acks_a.clone();
    mixed_for_p0.push(acks_b[0].clone());
    let p0 = peers.get_mut(&fleet.ids[0]).unwrap();
    p0.send(&ParentToWorker::Round4Acks(mixed_for_p0));
    match p0.recv() {
        WorkerToParent::Error(msg) => {
            assert!(
                msg.contains("equivocation"),
                "expected equivocation refusal, got: {msg}"
            );
        }
        other => panic!("peer 0 must refuse split-view equivocation, got: {other:?}"),
    }

    // Even if coordinator forwards ONLY 2 acks for view_a to peer 1 (< threshold 3),
    // peer 1 refuses to release any shares.
    let p1 = peers.get_mut(&fleet.ids[1]).unwrap();
    p1.send(&ParentToWorker::Round4Acks(acks_a));
    match p1.recv() {
        WorkerToParent::Error(msg) => {
            assert!(
                msg.contains("Not enough participants"),
                "expected insufficient-participants refusal, got: {msg}"
            );
        }
        other => panic!("peer 1 must refuse < t consistency acks, got: {other:?}"),
    }

    // Even if the 3 peers in view_b proceed, peer 0 (excluded from view_b) NEVER
    // released b_0 shares for view_b, and peers in view_b only reveal s_0^SK
    // (NEVER b_0!), so peer 0's masked input y_0 remains blinded by PRG(b_0).
    let mut view_b_unmasking = Vec::new();
    for id in &fleet.ids[2..5] {
        let peer = peers.get_mut(id).unwrap();
        peer.send(&ParentToWorker::Round4Acks(acks_b.clone()));
        match peer.recv() {
            WorkerToParent::Round4UnmaskingShares(shares) => view_b_unmasking.push(shares),
            other => panic!("expected view_b unmasking shares from peer {id:?}, got: {other:?}"),
        }
    }
    for pkg in &view_b_unmasking {
        assert!(
            !pkg.survivor_self_mask_shares.contains_key(&fleet.ids[0]),
            "peers in view_b must NEVER release peer 0's self-mask share b_0 alongside s_0^SK"
        );
    }

    for (_, peer) in peers {
        peer.terminate();
    }
}
