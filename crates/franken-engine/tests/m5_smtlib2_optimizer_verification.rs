//! Positive (`unsat`) + adversarial mutated-semantics negative (`sat`) Z3 verification tests
//! for M5 `QF_BV` + 4-level IFC lattice + 64-bit capability bitmask optimizer verification
//! (`bd-rc-2026-12-14-bridge-kbhh6.9` & `bd-rc-2026-12-14-bridge-kbhh6.10`).
//!
//! Proves via live Z3 that M5 genuinely distinguishes sound optimizations from unsound
//! mutations (no tautological `unsat`!):
//! - `ConstantFolding`: sound `3 + 4 -> 7` (`unsat`), bugged `3 + 4 -> 8` (`sat`),
//!   unsound safe-int overflow wrap `MAX_SAFE_INTEGER + 1 -> wrap` (`sat`).
//! - `DeadStoreElimination`: sound overwritten register (`unsat`), bugged deletion of live
//!   observable sink (`sat`).
//! - `StaticPurityIfcElision`: sound elision of `Public -> Internal` check (`unsat`),
//!   bugged elision of `Secret -> Public` check (`sat` with label witness).
//! - `CapabilityBranchPruning`: sound pruning when `M5_CAP_FS_READ` granted (`unsat`),
//!   bugged pruning when `M5_CAP_FS_READ` is NOT guaranteed (`sat` with capability witness).
//! - Determinism: two compilations yield bit-identical `.smt2` and `certificate_id`.
//! - Bundle emission: `build_verified_m5_optimization_carrier` reaches `FullyVerified` and
//!   emits valid `FE-CLAIM-019.proof.json` and `FE-CLAIM-020.proof.json`.

#![forbid(unsafe_code)]
#![cfg(feature = "governance-surfaces")]

use frankenengine_engine::optimization_proof_carriers::{
    IfcSecurityLevel, M5_CAP_FS_READ, M5_MAX_SAFE_INTEGER, M5_MIN_SAFE_INTEGER, M5BasicBlock,
    M5BinOp, M5BlockPrecondition, M5Op, M5OptimizationPair, M5OptimizationPassKind,
    OptimizationVerificationStatus, ProofResult, build_verified_m5_optimization_carrier,
    canonical_m5_verified_optimization_corpus, compile_m5_equivalence_smt2,
    verify_m5_optimization_pair,
};
use frankenengine_engine::policy_theorem_engine::invoke_z3;

fn assert_z3_available() {
    assert!(
        invoke_z3("(check-sat)", 2).is_ok(),
        "live z3 binary must be installed on PATH for M5 SMT-LIB2 verification tests"
    );
}

#[test]
fn m5_constant_folding_sound_vs_bugged_and_safe_int_overflow() {
    assert_z3_available();

    // (a) Sound constant fold: 3 + 4 -> 7 => Unsat (Verified).
    let sound_pair = M5OptimizationPair {
        pair_id: "cf_sound_3_plus_4".to_string(),
        pass_kind: M5OptimizationPassKind::ConstantFolding,
        input_slots: vec![],
        preconditions: vec![],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadConst {
                    dst: 0,
                    value: 3,
                    neg_zero: false,
                    label: IfcSecurityLevel::Public,
                },
                M5Op::LoadConst {
                    dst: 1,
                    value: 4,
                    neg_zero: false,
                    label: IfcSecurityLevel::Public,
                },
                M5Op::SafeBinOp {
                    dst: 2,
                    bin_op: M5BinOp::Add,
                    lhs: 0,
                    rhs: 1,
                },
                M5Op::Return { reg: 2 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadConst {
                    dst: 2,
                    value: 7,
                    neg_zero: false,
                    label: IfcSecurityLevel::Public,
                },
                M5Op::Return { reg: 2 },
            ],
        },
    };
    let sound_out = verify_m5_optimization_pair(&sound_pair).expect("compile & verify sound cf");
    assert_eq!(sound_out.z3_outcome, "unsat");
    assert_eq!(sound_out.verdict, ProofResult::Verified);
    assert!(sound_out.counterexample_model.is_none());

    // (b) Bugged constant fold: 3 + 4 -> 8 => Sat (Failed + counterexample).
    let mut bugged_pair = sound_pair.clone();
    bugged_pair.pair_id = "cf_bugged_3_plus_4_eq_8".to_string();
    bugged_pair.target_block = M5BasicBlock {
        ops: vec![
            M5Op::LoadConst {
                dst: 2,
                value: 8,
                neg_zero: false,
                label: IfcSecurityLevel::Public,
            },
            M5Op::Return { reg: 2 },
        ],
    };
    let bugged_out = verify_m5_optimization_pair(&bugged_pair).expect("compile & verify bugged cf");
    assert_eq!(bugged_out.z3_outcome, "sat");
    assert_eq!(bugged_out.verdict, ProofResult::Failed);
    assert!(
        bugged_out.counterexample_model.is_some(),
        "sat rejection must capture a concrete Z3 counterexample model"
    );

    // (c) Unsound safe-int overflow fold: MAX_SAFE_INTEGER + 1 -> wrap to MIN_SAFE_INTEGER => Sat.
    let overflow_pair = M5OptimizationPair {
        pair_id: "cf_unsound_overflow_wrap".to_string(),
        pass_kind: M5OptimizationPassKind::ConstantFolding,
        input_slots: vec![],
        preconditions: vec![],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadConst {
                    dst: 0,
                    value: M5_MAX_SAFE_INTEGER,
                    neg_zero: false,
                    label: IfcSecurityLevel::Public,
                },
                M5Op::LoadConst {
                    dst: 1,
                    value: 1,
                    neg_zero: false,
                    label: IfcSecurityLevel::Public,
                },
                M5Op::SafeBinOp {
                    dst: 2,
                    bin_op: M5BinOp::Add,
                    lhs: 0,
                    rhs: 1,
                },
                M5Op::Return { reg: 2 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadConst {
                    dst: 2,
                    value: M5_MIN_SAFE_INTEGER,
                    neg_zero: false,
                    label: IfcSecurityLevel::Public,
                },
                M5Op::Return { reg: 2 },
            ],
        },
    };
    let overflow_out =
        verify_m5_optimization_pair(&overflow_pair).expect("compile & verify overflow cf");
    assert_eq!(overflow_out.z3_outcome, "sat");
    assert_eq!(overflow_out.verdict, ProofResult::Failed);
    assert!(overflow_out.counterexample_model.is_some());
}

#[test]
fn m5_dead_store_elimination_sound_vs_deleted_observable_sink() {
    assert_z3_available();

    // (a) Sound DSE: overwritten local register eliminated => Unsat (Verified).
    let sound_dse = M5OptimizationPair {
        pair_id: "dse_sound_overwritten_local".to_string(),
        pass_kind: M5OptimizationPassKind::DeadStoreElimination,
        input_slots: vec![0, 1],
        preconditions: vec![
            M5BlockPrecondition::EntrySafeInt { slot: 0 },
            M5BlockPrecondition::EntrySafeInt { slot: 1 },
        ],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadInput { dst: 0, slot: 0 },
                M5Op::LoadInput { dst: 1, slot: 1 },
                M5Op::StoreReg { dst: 2, src: 0 },
                M5Op::StoreReg { dst: 2, src: 1 },
                M5Op::Return { reg: 2 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadInput { dst: 1, slot: 1 },
                M5Op::StoreReg { dst: 2, src: 1 },
                M5Op::Return { reg: 2 },
            ],
        },
    };
    let sound_out = verify_m5_optimization_pair(&sound_dse).expect("verify sound dse");
    assert_eq!(sound_out.z3_outcome, "unsat");
    assert_eq!(sound_out.verdict, ProofResult::Verified);

    // (b) Bugged DSE: deletes a live observable sink write => Sat (Failed).
    let bugged_dse = M5OptimizationPair {
        pair_id: "dse_bugged_deleted_observable_sink".to_string(),
        pass_kind: M5OptimizationPassKind::DeadStoreElimination,
        input_slots: vec![0],
        preconditions: vec![
            M5BlockPrecondition::EntrySafeInt { slot: 0 },
            M5BlockPrecondition::EntryLabelBound {
                slot: 0,
                max_label: IfcSecurityLevel::Public,
            },
        ],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadInput { dst: 0, slot: 0 },
                M5Op::ObservableSink {
                    src: 0,
                    sink_clearance: IfcSecurityLevel::Public,
                },
                M5Op::Return { reg: 0 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![M5Op::LoadInput { dst: 0, slot: 0 }, M5Op::Return { reg: 0 }],
        },
    };
    let bugged_out = verify_m5_optimization_pair(&bugged_dse).expect("verify bugged dse");
    assert_eq!(bugged_out.z3_outcome, "sat");
    assert_eq!(bugged_out.verdict, ProofResult::Failed);
    assert!(bugged_out.counterexample_model.is_some());
}

#[test]
fn m5_static_purity_ifc_elision_sound_vs_secret_to_public_violation() {
    assert_z3_available();

    // (a) Sound elision: Public input flowing to Internal sink check is redundant => Unsat.
    let sound_ifc = M5OptimizationPair {
        pair_id: "ifc_sound_public_to_internal".to_string(),
        pass_kind: M5OptimizationPassKind::StaticPurityIfcElision,
        input_slots: vec![0],
        preconditions: vec![
            M5BlockPrecondition::EntrySafeInt { slot: 0 },
            M5BlockPrecondition::EntryLabelBound {
                slot: 0,
                max_label: IfcSecurityLevel::Public,
            },
        ],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadInput { dst: 0, slot: 0 },
                M5Op::CheckIfcFlow {
                    src: 0,
                    sink_clearance: IfcSecurityLevel::Internal,
                },
                M5Op::Return { reg: 0 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![M5Op::LoadInput { dst: 0, slot: 0 }, M5Op::Return { reg: 0 }],
        },
    };
    let sound_out = verify_m5_optimization_pair(&sound_ifc).expect("verify sound ifc");
    assert_eq!(sound_out.z3_outcome, "unsat");
    assert_eq!(sound_out.verdict, ProofResult::Verified);

    // (b) Bugged elision: removes runtime check guarding Secret -> Public flow => Sat with label witness!
    let bugged_ifc = M5OptimizationPair {
        pair_id: "ifc_bugged_secret_to_public_elision".to_string(),
        pass_kind: M5OptimizationPassKind::StaticPurityIfcElision,
        input_slots: vec![0],
        preconditions: vec![M5BlockPrecondition::EntrySafeInt { slot: 0 }],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadInput { dst: 0, slot: 0 },
                M5Op::CheckIfcFlow {
                    src: 0,
                    sink_clearance: IfcSecurityLevel::Public,
                },
                M5Op::Return { reg: 0 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![M5Op::LoadInput { dst: 0, slot: 0 }, M5Op::Return { reg: 0 }],
        },
    };
    let bugged_out = verify_m5_optimization_pair(&bugged_ifc).expect("verify bugged ifc");
    assert_eq!(bugged_out.z3_outcome, "sat");
    assert_eq!(bugged_out.verdict, ProofResult::Failed);
    let model = bugged_out
        .counterexample_model
        .as_deref()
        .expect("sat IFC rejection must emit label counterexample witness");
    assert!(
        model.contains("in_ifc_0"),
        "counterexample model should witness violating in_ifc_0 label: {model}"
    );
}

#[test]
fn m5_capability_branch_pruning_sound_vs_missing_fs_read_capability() {
    assert_z3_available();

    // (a) Sound pruning when entry_caps statically guarantees M5_CAP_FS_READ => Unsat.
    let sound_cap = M5OptimizationPair {
        pair_id: "cap_sound_fs_read_granted".to_string(),
        pass_kind: M5OptimizationPassKind::CapabilityBranchPruning,
        input_slots: vec![0],
        preconditions: vec![M5BlockPrecondition::EntryCapabilityGranted {
            required_mask: M5_CAP_FS_READ,
        }],
        source_block: M5BasicBlock {
            ops: vec![
                M5Op::LoadInput { dst: 0, slot: 0 },
                M5Op::CheckCapability {
                    required_mask: M5_CAP_FS_READ,
                },
                M5Op::Return { reg: 0 },
            ],
        },
        target_block: M5BasicBlock {
            ops: vec![M5Op::LoadInput { dst: 0, slot: 0 }, M5Op::Return { reg: 0 }],
        },
    };
    let sound_out = verify_m5_optimization_pair(&sound_cap).expect("verify sound cap");
    assert_eq!(sound_out.z3_outcome, "unsat");
    assert_eq!(sound_out.verdict, ProofResult::Verified);

    // (b) Bugged pruning when entry_caps does NOT guarantee M5_CAP_FS_READ => Sat with bitmask witness!
    let mut bugged_cap = sound_cap.clone();
    bugged_cap.pair_id = "cap_bugged_fs_read_missing".to_string();
    bugged_cap.preconditions.clear();
    let bugged_out = verify_m5_optimization_pair(&bugged_cap).expect("verify bugged cap");
    assert_eq!(bugged_out.z3_outcome, "sat");
    assert_eq!(bugged_out.verdict, ProofResult::Failed);
    let model = bugged_out
        .counterexample_model
        .as_deref()
        .expect("sat capability rejection must emit entry_caps witness");
    assert!(
        model.contains("entry_caps"),
        "counterexample model should witness unauthorized entry_caps bitmask: {model}"
    );
}

#[test]
fn m5_compilation_is_bit_deterministic_and_emits_valid_fe_claim_019_020_bundles() {
    assert_z3_available();

    for pair in canonical_m5_verified_optimization_corpus() {
        let a = compile_m5_equivalence_smt2(&pair).expect("first compile");
        let b = compile_m5_equivalence_smt2(&pair).expect("second compile");
        assert_eq!(a.standalone_smt2, b.standalone_smt2);
        assert_eq!(a.smt2_sha256, b.smt2_sha256);
        assert_eq!(a.certificate_id, b.certificate_id);
        assert!(a.standalone_smt2.starts_with("(set-logic QF_BV)\n"));
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let smt2_dir = tmp.path().join("smt2");
    let (carrier, outcomes) =
        build_verified_m5_optimization_carrier(Some(&smt2_dir)).expect("build verified carrier");
    assert_eq!(outcomes.len(), 4);
    assert_eq!(
        carrier.verification_status,
        OptimizationVerificationStatus::FullyVerified
    );
    for outcome in &outcomes {
        assert_eq!(outcome.verdict, ProofResult::Verified);
        assert_eq!(outcome.z3_outcome, "unsat");
        let smt_file = smt2_dir.join(format!("{}.smt2", outcome.compiled.pair_id));
        assert!(smt_file.is_file(), "expected {}", smt_file.display());
    }

    let bundles = carrier
        .emit_fe_claim_019_020_proof_bundles(tmp.path())
        .expect("emit FE-CLAIM-019/020");
    assert_eq!(bundles.len(), 2);
    for bundle in &bundles {
        assert!(bundle.path.is_file());
        let raw = std::fs::read_to_string(&bundle.path).expect("read emitted proof bundle");
        assert!(raw.contains("\"verdict\": \"proven\""));
        assert!(raw.contains("\"content_hash\": \"sha256:"));
        // Ensure zero fixture/simulation marker substrings rejected by G.10 gate.
        for forbidden in [
            "simulate",
            "simulated",
            "placeholder",
            "MockCertificate",
            "hot_paths_simulation",
        ] {
            assert!(
                !raw.contains(forbidden),
                "emitted proof bundle {} contains forbidden fragment `{forbidden}`",
                bundle.path.display()
            );
        }
    }
}
