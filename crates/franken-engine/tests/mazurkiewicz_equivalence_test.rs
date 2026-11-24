#![forbid(unsafe_code)]

//! Integration and negative-refusal test suite for Track HH.2 (`bd-cixqu.34.2`)
//! and Track HH.3 (`bd-cixqu.34.3`): Mazurkiewicz trace-equivalence checking,
//! explicit `happens_before` causal-edge enforcement, and `ReplayEngine`
//! invariance.

use frankenengine_engine::deterministic_replay::{
    NondeterminismSource, NondeterminismTrace, ReplayEngine, ReplayError, ReplayMode,
};
use frankenengine_engine::effect_set::{EffectKind, EffectSet};
use frankenengine_engine::trace::{
    EquivalenceRefusalReason, EquivalenceVerdict, HappensBeforeEdge, HappensBeforeGraph,
    MazurkiewiczEquivalenceChecker, MazurkiewiczEquivalenceError, ReplayEquivalenceRefusal,
    TraceComparisonGranularity, TraceEquivalenceReport, TraceSide,
};
use frankenengine_engine::trace_independence::{
    IfcLabelDependency, TraceDependencyReason, TraceEventDeclaration, TraceEventId, TraceEventPair,
    TraceIndependenceRelation,
};
use std::collections::BTreeSet;

fn eid(name: &str) -> TraceEventId {
    TraceEventId::new(name).expect("valid trace event id")
}

fn lbl(name: &str) -> IfcLabelDependency {
    IfcLabelDependency::new(name).expect("valid ifc label")
}

fn decl(name: &str, effects: &[EffectKind], labels: &[&str]) -> TraceEventDeclaration {
    TraceEventDeclaration::new(
        eid(name),
        EffectSet::from_iter_of(effects.iter().copied()),
        labels.iter().map(|s| lbl(s)).collect(),
    )
}

fn hb(before: &str, after: &str) -> HappensBeforeEdge {
    HappensBeforeEdge::new(eid(before), eid(after)).expect("valid happens_before edge")
}

fn ids(names: &[&str]) -> Vec<TraceEventId> {
    names.iter().map(|s| eid(s)).collect()
}

fn finalized_trace(
    session: &str,
    entries: &[(NondeterminismSource, &[u8], u64, &str)],
) -> NondeterminismTrace {
    let mut trace = NondeterminismTrace::new(session);
    for (source, value, vts, component) in entries {
        trace.capture(source.clone(), value.to_vec(), *vts, *component);
    }
    let end_vts = entries.last().map_or(0, |e| e.2.saturating_add(1));
    trace.finalise(end_vts);
    trace
}

// ============================================================================
// 1. Core Mazurkiewicz Equivalence (Identical, Independent, Mixed)
// ============================================================================

#[test]
fn hh2_identical_single_event_trace_is_equivalent() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [decl("only", &[EffectKind::FsRead], &["l1"])],
        [],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["only"]),
            &ids(&["only"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(matches!(
        report.verdict,
        EquivalenceVerdict::Equivalent { step_count: 1, .. }
    ));
}

#[test]
fn hh2_identical_multi_event_trace_with_dependencies_is_equivalent() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("e1", &[EffectKind::FsRead], &["s"]),
            decl("e2", &[EffectKind::FsRead], &["s"]),
            decl("e3", &[EffectKind::FsWrite], &["s"]),
        ],
        [hb("e1", "e2"), hb("e2", "e3")],
    )
    .unwrap();
    let seq = ids(&["e1", "e2", "e3"]);
    let report = checker
        .check_equivalence(&seq, &seq, TraceComparisonGranularity::EventLevel)
        .unwrap();
    assert!(matches!(
        report.verdict,
        EquivalenceVerdict::Equivalent { step_count: 3, .. }
    ));
}

#[test]
fn hh2_all_permutations_of_three_independent_events_share_one_foata_hash() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("fs", &[EffectKind::FsRead], &["l_fs"]),
            decl("net", &[EffectKind::NetConnect], &["l_net"]),
            decl("clk", &[EffectKind::ClockRead], &["l_clk"]),
        ],
        [],
    )
    .unwrap();
    let permutations = [
        ["fs", "net", "clk"],
        ["fs", "clk", "net"],
        ["net", "fs", "clk"],
        ["net", "clk", "fs"],
        ["clk", "fs", "net"],
        ["clk", "net", "fs"],
    ];
    let baseline = checker
        .normalize(
            &ids(&permutations[0]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert_eq!(baseline.steps.len(), 1);
    assert_eq!(baseline.canonical_sequence(), ids(&["clk", "fs", "net"]));

    for perm in &permutations[1..] {
        let report = checker
            .check_equivalence(
                &ids(&permutations[0]),
                &ids(perm),
                TraceComparisonGranularity::EventLevel,
            )
            .unwrap();
        match &report.verdict {
            EquivalenceVerdict::Equivalent {
                normal_form_hash,
                step_count,
            } => {
                assert_eq!(*normal_form_hash, baseline.content_hash());
                assert_eq!(*step_count, 1);
            }
            other => panic!("expected Equivalent for {perm:?}, got {other:?}"),
        }
    }
}

#[test]
fn hh2_diamond_dag_allows_concurrent_branches_while_pinning_join_order() {
    // init -> (branch_a || branch_b) -> commit
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("init", &[EffectKind::PolicyRequest], &["boot"]),
            decl("branch_a", &[EffectKind::FsRead], &["a"]),
            decl("branch_b", &[EffectKind::NetConnect], &["b"]),
            decl("commit", &[EffectKind::FsWrite], &["done"]),
        ],
        [
            hb("init", "branch_a"),
            hb("init", "branch_b"),
            hb("branch_a", "commit"),
            hb("branch_b", "commit"),
        ],
    )
    .unwrap();

    let report = checker
        .check_equivalence(
            &ids(&["init", "branch_a", "branch_b", "commit"]),
            &ids(&["init", "branch_b", "branch_a", "commit"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(matches!(
        report.verdict,
        EquivalenceVerdict::Equivalent { step_count: 3, .. }
    ));
    let foata = report.left_foata.unwrap();
    assert_eq!(foata.steps[0], BTreeSet::from([eid("init")]));
    assert_eq!(
        foata.steps[1],
        BTreeSet::from([eid("branch_a"), eid("branch_b")])
    );
    assert_eq!(foata.steps[2], BTreeSet::from([eid("commit")]));
}

#[test]
fn hh2_interleaved_independent_chains_commute_across_chains_only() {
    // Chain 1: a1 -> a2 (shared FsRead), Chain 2: b1 -> b2 (shared NetConnect)
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a1", &[EffectKind::FsRead], &["c1"]),
            decl("a2", &[EffectKind::FsRead], &["c1"]),
            decl("b1", &[EffectKind::NetConnect], &["c2"]),
            decl("b2", &[EffectKind::NetConnect], &["c2"]),
        ],
        [],
    )
    .unwrap();

    let legal = checker
        .check_equivalence(
            &ids(&["a1", "a2", "b1", "b2"]),
            &ids(&["b1", "a1", "b2", "a2"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(matches!(
        legal.verdict,
        EquivalenceVerdict::Equivalent { step_count: 2, .. }
    ));

    let illegal = checker
        .check_equivalence(
            &ids(&["a1", "a2", "b1", "b2"]),
            &ids(&["a2", "a1", "b1", "b2"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!illegal.verdict.is_equivalent());
}

#[test]
fn hh2_from_relation_matches_from_declarations_on_mixed_dependency_graph() {
    let decls = [
        decl("e1", &[EffectKind::FsRead], &["public"]),
        decl("e2", &[EffectKind::NetConnect], &["net"]),
        decl("e3", &[EffectKind::ClockRead], &["public"]),
        decl("e4", &[EffectKind::PolicyRequest], &["net"]),
        decl(
            "e5",
            &[EffectKind::FsRead, EffectKind::ClockRead],
            &["audit"],
        ),
    ];
    let relation = TraceIndependenceRelation::derive(decls.clone()).unwrap();
    let hb_edges = [hb("e1", "e4")];

    let c_decl =
        MazurkiewiczEquivalenceChecker::from_declarations(decls, hb_edges.clone()).unwrap();
    let c_rel = MazurkiewiczEquivalenceChecker::from_relation(relation, hb_edges).unwrap();

    let t1 = ids(&["e1", "e2", "e3", "e4", "e5"]);
    let t2 = ids(&["e2", "e1", "e4", "e3", "e5"]);

    let rep_decl = c_decl
        .check_equivalence(&t1, &t2, TraceComparisonGranularity::EventLevel)
        .unwrap();
    let rep_rel = c_rel
        .check_equivalence(&t1, &t2, TraceComparisonGranularity::EventLevel)
        .unwrap();
    assert_eq!(rep_decl, rep_rel);
    assert_eq!(rep_decl.content_hash(), rep_rel.content_hash());
    assert!(rep_decl.verdict.is_equivalent());
}

// ============================================================================
// 2. HH.3 Negative Tests: Happens-Before Causal-Edge-Crossing Refusals
// ============================================================================

#[test]
fn hh3_pin1_legal_concurrent_reorder_accepted_with_unrelated_happens_before() {
    // a -> b is causal, while c and d are completely independent of each other
    // and of a/b.
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::FsRead], &["l_a"]),
            decl("b", &[EffectKind::FsWrite], &["l_b"]),
            decl("c", &[EffectKind::NetConnect], &["l_c"]),
            decl("d", &[EffectKind::ClockRead], &["l_d"]),
        ],
        [hb("a", "b")],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["a", "c", "b", "d"]),
            &ids(&["d", "a", "b", "c"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(report.verdict.is_equivalent());
    assert_eq!(report.happens_before_edges, BTreeSet::from([hb("a", "b")]));
}

#[test]
fn hh3_pin2_direct_causal_edge_crossing_swap_is_refused() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("send_msg", &[EffectKind::NetConnect], &["chan_out"]),
            decl("recv_msg", &[EffectKind::ClockRead], &["chan_in"]),
        ],
        [hb("send_msg", "recv_msg")],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["send_msg", "recv_msg"]),
            &ids(&["recv_msg", "send_msg"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!report.verdict.is_equivalent());
}

#[test]
fn hh3_pin3_refusal_names_exact_violated_happens_before_edge_and_positions() {
    let edge = hb("acquire_lock", "release_lock");
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("acquire_lock", &[EffectKind::PolicyRequest], &["l1"]),
            decl("unrelated", &[EffectKind::ClockRead], &["l2"]),
            decl("release_lock", &[EffectKind::NetConnect], &["l3"]),
        ],
        [edge.clone()],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["acquire_lock", "unrelated", "release_lock"]),
            &ids(&["release_lock", "unrelated", "acquire_lock"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent {
            reasons,
            left_normal_form_hash,
            right_normal_form_hash,
        } => {
            assert!(left_normal_form_hash.is_some());
            assert!(right_normal_form_hash.is_none());
            assert_eq!(reasons.len(), 1);
            match &reasons[0] {
                EquivalenceRefusalReason::HappensBeforeViolation(v) => {
                    assert_eq!(v.side, TraceSide::Right);
                    assert_eq!(v.edge, edge);
                    assert_eq!(v.causal_chain, vec![edge.clone()]);
                    assert_eq!(v.before_position, 2);
                    assert_eq!(v.after_position, 0);
                }
                other => panic!("expected HappensBeforeViolation, got {other:?}"),
            }
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
    assert!(
        report.audit_events.iter().any(|ev| {
            ev.event_kind == "happens_before_violation" && ev.violated_edge.as_ref() == Some(&edge)
        }),
        "structured audit log must name the crossed happens_before edge: {:?}",
        report.audit_events
    );
}

#[test]
fn hh3_happens_before_violation_on_left_side_is_refused() {
    let edge = hb("prepare", "commit");
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("prepare", &[EffectKind::FsRead], &["l1"]),
            decl("commit", &[EffectKind::NetConnect], &["l2"]),
        ],
        [edge.clone()],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["commit", "prepare"]),
            &ids(&["prepare", "commit"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert!(reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v)
                    if v.side == TraceSide::Left && v.edge == edge
            )));
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh3_multiple_crossed_happens_before_edges_are_all_reported_deterministically() {
    let e1 = hb("a", "b");
    let e2 = hb("c", "d");
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::FsRead], &["la"]),
            decl("b", &[EffectKind::FsWrite], &["lb"]),
            decl("c", &[EffectKind::NetConnect], &["lc"]),
            decl("d", &[EffectKind::ClockRead], &["ld"]),
        ],
        [e1.clone(), e2.clone()],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["a", "b", "c", "d"]),
            &ids(&["b", "a", "d", "c"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert_eq!(reasons.len(), 2);
            assert!(reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v) if v.edge == e1
            )));
            assert!(reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v) if v.edge == e2
            )));
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh3_deep_transitive_chain_violation_names_full_causal_chain_when_intermediates_absent() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("n0", &[EffectKind::FsRead], &["l0"]),
            decl("n1", &[EffectKind::FsWrite], &["l1"]),
            decl("n2", &[EffectKind::NetConnect], &["l2"]),
            decl("n3", &[EffectKind::ClockRead], &["l3"]),
        ],
        [hb("n0", "n1"), hb("n1", "n2"), hb("n2", "n3")],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["n0", "n3"]),
            &ids(&["n3", "n0"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert_eq!(reasons.len(), 1);
            match &reasons[0] {
                EquivalenceRefusalReason::HappensBeforeViolation(v) => {
                    assert_eq!(v.edge, hb("n0", "n3"));
                    assert_eq!(
                        v.causal_chain,
                        vec![hb("n0", "n1"), hb("n1", "n2"), hb("n2", "n3")]
                    );
                }
                other => panic!("expected HappensBeforeViolation, got {other:?}"),
            }
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh3_diamond_join_inversion_names_violated_branch_to_commit_edge() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("init", &[EffectKind::PolicyRequest], &["boot"]),
            decl("branch_a", &[EffectKind::FsRead], &["a"]),
            decl("branch_b", &[EffectKind::NetConnect], &["b"]),
            decl("commit", &[EffectKind::FsWrite], &["done"]),
        ],
        [
            hb("init", "branch_a"),
            hb("init", "branch_b"),
            hb("branch_a", "commit"),
            hb("branch_b", "commit"),
        ],
    )
    .unwrap();

    // Swapping commit ahead of branch_b violates branch_b -> commit.
    let report = checker
        .check_equivalence(
            &ids(&["init", "branch_a", "branch_b", "commit"]),
            &ids(&["init", "branch_a", "commit", "branch_b"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert!(reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v)
                    if v.edge == hb("branch_b", "commit")
            )));
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh3_happens_before_violation_also_refuses_in_operation_level_mode() {
    // Even if `a` occurs once before `b`, a later `a` after `b` crosses a -> b.
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::FsRead], &["la"]),
            decl("b", &[EffectKind::NetConnect], &["lb"]),
        ],
        [hb("a", "b")],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["a", "a", "b"]),
            &ids(&["a", "b", "a"]),
            TraceComparisonGranularity::OperationLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert!(reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v)
                    if v.side == TraceSide::Right
                        && v.edge == hb("a", "b")
                        && v.before_position == 2
                        && v.after_position == 1
            )));
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh3_from_relation_enforces_happens_before_over_independent_pair() {
    let relation = TraceIndependenceRelation::derive([
        decl("x", &[EffectKind::FsRead], &["lx"]),
        decl("y", &[EffectKind::NetConnect], &["ly"]),
    ])
    .unwrap();
    assert!(relation.commute(&eid("x"), &eid("y")));

    let checker = MazurkiewiczEquivalenceChecker::from_relation(relation, [hb("x", "y")]).unwrap();
    assert!(!checker.effective_commute(&eid("x"), &eid("y")));
    let report = checker
        .check_equivalence(
            &ids(&["x", "y"]),
            &ids(&["y", "x"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!report.verdict.is_equivalent());
    assert!(matches!(
        &report.verdict,
        EquivalenceVerdict::NonEquivalent { reasons, .. }
            if reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v) if v.edge == hb("x", "y")
            ))
    ));
}

#[test]
fn hh3_happens_before_graph_rejects_two_node_cycle() {
    let events = BTreeSet::from([eid("a"), eid("b")]);
    let err = HappensBeforeGraph::new(&events, [hb("a", "b"), hb("b", "a")]).unwrap_err();
    assert!(matches!(
        err,
        MazurkiewiczEquivalenceError::HappensBeforeCycle { cycle } if cycle.len() == 3
    ));
}

#[test]
fn hh3_happens_before_graph_content_hash_is_insertion_order_independent() {
    let events = BTreeSet::from([eid("a"), eid("b"), eid("c")]);
    let g1 = HappensBeforeGraph::new(&events, [hb("a", "b"), hb("b", "c")]).unwrap();
    let g2 = HappensBeforeGraph::new(&events, [hb("b", "c"), hb("a", "b")]).unwrap();
    assert_eq!(g1.direct_edges, g2.direct_edges);
    assert_eq!(g1.content_hash(), g2.content_hash());
    assert_eq!(
        g1.causal_path(&eid("a"), &eid("c")),
        Some(vec![hb("a", "b"), hb("b", "c")])
    );
}

// ============================================================================
// 3. Static Dependence Conflicts (Shared Effects & Shared IFC Labels)
// ============================================================================

#[test]
fn hh2_shared_effect_and_shared_ifc_label_both_recorded_in_conflict() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("w1", &[EffectKind::FsWrite], &["tenant-a"]),
            decl("w2", &[EffectKind::FsWrite], &["tenant-a"]),
        ],
        [],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["w1", "w2"]),
            &ids(&["w2", "w1"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => match &reasons[0] {
            EquivalenceRefusalReason::DependentOrderViolation(c) => {
                assert_eq!(c.pair, TraceEventPair::new(eid("w1"), eid("w2")).unwrap());
                assert!(
                    c.reasons
                        .contains(&TraceDependencyReason::SharedEffect(EffectKind::FsWrite))
                );
                assert!(
                    c.reasons
                        .contains(&TraceDependencyReason::SharedIfcLabel(lbl("tenant-a")))
                );
            }
            other => panic!("expected DependentOrderViolation, got {other:?}"),
        },
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh2_operation_level_dependent_interleaving_mismatch_is_refused() {
    // [op_a, op_b, op_a] vs [op_a, op_a, op_b] when op_a and op_b share FsWrite.
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("op_a", &[EffectKind::FsWrite], &["l1"]),
            decl("op_b", &[EffectKind::FsWrite], &["l2"]),
        ],
        [],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["op_a", "op_b", "op_a"]),
            &ids(&["op_a", "op_a", "op_b"]),
            TraceComparisonGranularity::OperationLevel,
        )
        .unwrap();
    assert!(matches!(
        &report.verdict,
        EquivalenceVerdict::NonEquivalent { reasons, .. }
            if matches!(&reasons[0], EquivalenceRefusalReason::DependentOrderViolation(_))
    ));
}

#[test]
fn hh2_operation_level_independent_interleaving_is_equivalent() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("op_fs", &[EffectKind::FsRead], &["l_fs"]),
            decl("op_net", &[EffectKind::NetConnect], &["l_net"]),
            decl("op_clk", &[EffectKind::ClockRead], &["l_clk"]),
        ],
        [],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["op_fs", "op_net", "op_clk", "op_fs", "op_net"]),
            &ids(&["op_clk", "op_net", "op_net", "op_fs", "op_fs"]),
            TraceComparisonGranularity::OperationLevel,
        )
        .unwrap();
    assert!(matches!(
        report.verdict,
        EquivalenceVerdict::Equivalent { step_count: 2, .. }
    ));
}

#[test]
fn hh2_empty_effect_and_empty_label_events_commute_unless_hb_constrained() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("pure_a", &[], &[]),
            decl("pure_b", &[], &[]),
            decl("pure_c", &[], &[]),
        ],
        [hb("pure_a", "pure_c")],
    )
    .unwrap();
    assert!(checker.effective_commute(&eid("pure_a"), &eid("pure_b")));
    assert!(checker.effective_commute(&eid("pure_b"), &eid("pure_c")));
    assert!(!checker.effective_commute(&eid("pure_a"), &eid("pure_c")));

    let eq = checker
        .check_equivalence(
            &ids(&["pure_a", "pure_b", "pure_c"]),
            &ids(&["pure_b", "pure_a", "pure_c"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(eq.verdict.is_equivalent());

    let neq = checker
        .check_equivalence(
            &ids(&["pure_a", "pure_b", "pure_c"]),
            &ids(&["pure_c", "pure_b", "pure_a"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!neq.verdict.is_equivalent());
}

// ============================================================================
// 4. Error Handling & Boundary Cases
// ============================================================================

#[test]
fn hh2_unknown_event_in_left_trace_fails_closed() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [decl("known", &[EffectKind::FsRead], &[])],
        [],
    )
    .unwrap();
    let err = checker
        .check_equivalence(
            &ids(&["known", "mystery"]),
            &ids(&["known"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap_err();
    assert_eq!(
        err,
        MazurkiewiczEquivalenceError::UnknownTraceEvent {
            side: TraceSide::Left,
            position: 1,
            event_id: eid("mystery"),
        }
    );
}

#[test]
fn hh2_duplicate_event_in_right_event_level_trace_fails_closed() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [decl("a", &[EffectKind::FsRead], &[])],
        [],
    )
    .unwrap();
    let err = checker
        .check_equivalence(
            &ids(&["a"]),
            &ids(&["a", "a"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap_err();
    assert_eq!(
        err,
        MazurkiewiczEquivalenceError::DuplicateEventInEventLevelTrace {
            side: TraceSide::Right,
            event_id: eid("a"),
            first_position: 0,
            duplicate_position: 1,
        }
    );
}

#[test]
fn hh2_multiset_count_mismatch_in_operation_level_mode_names_exact_counts() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::FsRead], &[]),
            decl("b", &[EffectKind::NetConnect], &[]),
        ],
        [],
    )
    .unwrap();
    let report = checker
        .check_equivalence(
            &ids(&["a", "a", "b"]),
            &ids(&["a", "b", "b"]),
            TraceComparisonGranularity::OperationLevel,
        )
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert_eq!(reasons.len(), 2);
            assert!(
                reasons.contains(&EquivalenceRefusalReason::EventMultisetMismatch {
                    event_id: eid("a"),
                    left_count: 2,
                    right_count: 1,
                })
            );
            assert!(
                reasons.contains(&EquivalenceRefusalReason::EventMultisetMismatch {
                    event_id: eid("b"),
                    left_count: 1,
                    right_count: 2,
                })
            );
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

#[test]
fn hh2_report_content_hash_distinguishes_equivalent_from_non_equivalent_and_roundtrips() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::FsRead], &["l1"]),
            decl("b", &[EffectKind::NetConnect], &["l2"]),
        ],
        [hb("a", "b")],
    )
    .unwrap();
    let eq_report = checker
        .check_equivalence(
            &ids(&["a", "b"]),
            &ids(&["a", "b"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    let neq_report = checker
        .check_equivalence(
            &ids(&["a", "b"]),
            &ids(&["b", "a"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert_ne!(eq_report.content_hash(), neq_report.content_hash());

    for report in [&eq_report, &neq_report] {
        let json = serde_json::to_string(report).unwrap();
        let restored: TraceEquivalenceReport = serde_json::from_str(&json).unwrap();
        assert_eq!(*report, restored);
        assert_eq!(report.content_hash(), restored.content_hash());
    }
}

// ============================================================================
// 5. O(n log n) Scale & Partial-Order Performance Verification
// ============================================================================

#[test]
fn hh2_large_trace_scale_two_thousand_events_normalizes_in_o_n_log_n() {
    // 1000 independent pairs (2000 distinct events): brute-force enumeration
    // would be 2^1000; Foata normalization completes deterministically in ms.
    let mut declarations = Vec::with_capacity(2000);
    let mut left = Vec::with_capacity(2000);
    let mut right = Vec::with_capacity(2000);
    let mut edges = Vec::with_capacity(999);

    for i in 0..1000usize {
        let a_name = format!("fs_{i:04}");
        let b_name = format!("net_{i:04}");
        declarations.push(decl(&a_name, &[EffectKind::FsRead], &[&format!("fs_{i}")]));
        declarations.push(decl(
            &b_name,
            &[EffectKind::NetConnect],
            &[&format!("net_{i}")],
        ));
        let a_id = eid(&a_name);
        let b_id = eid(&b_name);
        left.push(a_id.clone());
        left.push(b_id.clone());
        // Swap each independent (fs_i, net_i) pair on the right.
        right.push(b_id);
        right.push(a_id.clone());
        if i > 0 {
            edges.push(hb(&format!("fs_{:04}", i - 1), &a_name));
        }
    }

    let checker = MazurkiewiczEquivalenceChecker::from_declarations(declarations, edges).unwrap();
    let report = checker
        .check_equivalence(&left, &right, TraceComparisonGranularity::EventLevel)
        .unwrap();
    assert!(matches!(
        report.verdict,
        EquivalenceVerdict::Equivalent {
            step_count: 1000,
            ..
        }
    ));
}

#[test]
fn hh3_large_trace_single_causal_swap_in_middle_is_caught_precisely() {
    let mut declarations = Vec::with_capacity(200);
    let mut left = Vec::with_capacity(200);
    let mut edges = Vec::with_capacity(199);

    for i in 0..200usize {
        let name = format!("step_{i:03}");
        declarations.push(decl(&name, &[], &[]));
        left.push(eid(&name));
        if i > 0 {
            edges.push(hb(&format!("step_{:03}", i - 1), &name));
        }
    }
    let mut right = left.clone();
    right.swap(100, 101);

    let checker = MazurkiewiczEquivalenceChecker::from_declarations(declarations, edges).unwrap();
    let report = checker
        .check_equivalence(&left, &right, TraceComparisonGranularity::EventLevel)
        .unwrap();
    match &report.verdict {
        EquivalenceVerdict::NonEquivalent { reasons, .. } => {
            assert_eq!(reasons.len(), 1);
            assert!(matches!(
                &reasons[0],
                EquivalenceRefusalReason::HappensBeforeViolation(v)
                    if v.edge == hb("step_100", "step_101")
                        && v.before_position == 101
                        && v.after_position == 100
            ));
        }
        other => panic!("expected NonEquivalent, got {other:?}"),
    }
}

// ============================================================================
// 6. ReplayEngine Integration & Invariance Guarantees
// ============================================================================

#[test]
fn hh2_replay_equivalent_traces_produce_byte_identical_canonical_replay_streams() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("boot", &[EffectKind::PolicyRequest], &["boot"]),
            decl("read_a", &[EffectKind::FsRead], &["file_a"]),
            decl("fetch_b", &[EffectKind::NetConnect], &["host_b"]),
            decl("finish", &[EffectKind::ClockRead], &["done"]),
        ],
        [
            hb("boot", "read_a"),
            hb("boot", "fetch_b"),
            hb("read_a", "finish"),
            hb("fetch_b", "finish"),
        ],
    )
    .unwrap();

    let t_left = finalized_trace(
        "canonical-session",
        &[
            (
                NondeterminismSource::LaneSelectionRandom,
                b"lane0",
                1,
                "router",
            ),
            (NondeterminismSource::ResourceCheck, b"cfg=1", 2, "fs"),
            (
                NondeterminismSource::ExternalApiResponse,
                b"200-ok",
                3,
                "net",
            ),
            (NondeterminismSource::TimerRead, b"t=42", 4, "clock"),
        ],
    );
    let t_right = finalized_trace(
        "canonical-session",
        &[
            (
                NondeterminismSource::LaneSelectionRandom,
                b"lane0",
                1,
                "router",
            ),
            (
                NondeterminismSource::ExternalApiResponse,
                b"200-ok",
                2,
                "net",
            ),
            (NondeterminismSource::ResourceCheck, b"cfg=1", 3, "fs"),
            (NondeterminismSource::TimerRead, b"t=42", 4, "clock"),
        ],
    );

    let canon_left = checker
        .canonicalize_nondeterminism_trace(
            &t_left,
            &ids(&["boot", "read_a", "fetch_b", "finish"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    let canon_right = checker
        .canonicalize_nondeterminism_trace(
            &t_right,
            &ids(&["boot", "fetch_b", "read_a", "finish"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert_eq!(canon_left, canon_right);

    // Feed both canonical traces into independent Strict ReplayEngines and verify
    // identical replayed byte outputs.
    let mut eng_l = ReplayEngine::new(canon_left.clone(), ReplayMode::Strict);
    let mut eng_r = ReplayEngine::new(canon_right.clone(), ReplayMode::Strict);
    let mut outputs_l = Vec::new();
    let mut outputs_r = Vec::new();
    for ev in &canon_left.events {
        outputs_l.push(eng_l.replay_next(ev.source.clone(), &ev.value).unwrap());
        outputs_r.push(eng_r.replay_next(ev.source.clone(), &ev.value).unwrap());
    }
    assert_eq!(outputs_l, outputs_r);
    assert!(eng_l.is_complete() && eng_r.is_complete());

    let report = checker
        .verify_replay_equivalence(
            &t_left,
            &ids(&["boot", "read_a", "fetch_b", "finish"]),
            &t_right,
            &ids(&["boot", "fetch_b", "read_a", "finish"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(report.replay_equivalent);
    assert_eq!(report.replayed_event_count, 4);
    assert!(report.canonical_replay_hash.is_some());
}

#[test]
fn hh3_replay_equivalence_refuses_happens_before_crossing_trace() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("auth", &[EffectKind::PolicyRequest], &["auth"]),
            decl("egress", &[EffectKind::NetConnect], &["net"]),
        ],
        [hb("auth", "egress")],
    )
    .unwrap();

    let t_left = finalized_trace(
        "s1",
        &[
            (
                NondeterminismSource::SecurityViolation,
                b"allow",
                1,
                "policy",
            ),
            (NondeterminismSource::ExternalApiResponse, b"ok", 2, "net"),
        ],
    );
    let t_right = finalized_trace(
        "s2",
        &[
            (NondeterminismSource::ExternalApiResponse, b"ok", 1, "net"),
            (
                NondeterminismSource::SecurityViolation,
                b"allow",
                2,
                "policy",
            ),
        ],
    );

    let report = checker
        .verify_replay_equivalence(
            &t_left,
            &ids(&["auth", "egress"]),
            &t_right,
            &ids(&["egress", "auth"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!report.replay_equivalent);
    assert!(report.canonical_replay_hash.is_none());
    match report.refusal {
        Some(ReplayEquivalenceRefusal::TraceNotEquivalent(reasons)) => {
            assert!(reasons.iter().any(|r| matches!(
                r,
                EquivalenceRefusalReason::HappensBeforeViolation(v)
                    if v.edge == hb("auth", "egress")
            )));
        }
        other => panic!("expected TraceNotEquivalent naming auth -> egress, got {other:?}"),
    }
}

#[test]
fn hh2_replay_equivalence_refuses_deterministic_witness_divergence() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::ClockRead], &["l1"]),
            decl("b", &[EffectKind::NetConnect], &["l2"]),
        ],
        [],
    )
    .unwrap();

    let mut t_left = finalized_trace(
        "w1",
        &[
            (NondeterminismSource::TimerRead, b"1", 1, "clk"),
            (NondeterminismSource::ExternalApiResponse, b"2", 2, "net"),
        ],
    );
    t_left.witness_deterministic(NondeterminismSource::PropertyResolution, b"prop=x");

    let mut t_right = finalized_trace(
        "w2",
        &[
            (NondeterminismSource::ExternalApiResponse, b"2", 1, "net"),
            (NondeterminismSource::TimerRead, b"1", 2, "clk"),
        ],
    );
    t_right.witness_deterministic(NondeterminismSource::PropertyResolution, b"prop=y");

    let report = checker
        .verify_replay_equivalence(
            &t_left,
            &ids(&["a", "b"]),
            &t_right,
            &ids(&["b", "a"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!report.replay_equivalent);
    assert!(matches!(
        report.refusal,
        Some(ReplayEquivalenceRefusal::DeterministicWitnessMismatch { .. })
    ));
}

#[test]
fn hh2_replay_equivalence_refuses_component_mismatch_on_equivalent_ids() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("a", &[EffectKind::ClockRead], &["l1"]),
            decl("b", &[EffectKind::NetConnect], &["l2"]),
        ],
        [],
    )
    .unwrap();
    let t_left = finalized_trace(
        "c1",
        &[
            (NondeterminismSource::TimerRead, b"1", 1, "clk-primary"),
            (NondeterminismSource::ExternalApiResponse, b"2", 2, "net"),
        ],
    );
    let t_right = finalized_trace(
        "c2",
        &[
            (NondeterminismSource::ExternalApiResponse, b"2", 1, "net"),
            (NondeterminismSource::TimerRead, b"1", 2, "clk-spoofed"),
        ],
    );
    let report = checker
        .verify_replay_equivalence(
            &t_left,
            &ids(&["a", "b"]),
            &t_right,
            &ids(&["b", "a"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap();
    assert!(!report.replay_equivalent);
    assert!(matches!(
        report.refusal,
        Some(ReplayEquivalenceRefusal::CanonicalPayloadMismatch {
            ref left_component,
            ref right_component,
            ..
        }) if left_component == "clk-primary" && right_component == "clk-spoofed"
    ));
}

#[test]
fn hh2_replay_equivalence_rejects_mismatched_event_id_slice_length() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [decl("a", &[EffectKind::ClockRead], &["l1"])],
        [],
    )
    .unwrap();
    let trace = finalized_trace("len", &[(NondeterminismSource::TimerRead, b"1", 1, "clk")]);
    let err = checker
        .canonicalize_nondeterminism_trace(&trace, &[], TraceComparisonGranularity::EventLevel)
        .unwrap_err();
    assert_eq!(
        err,
        MazurkiewiczEquivalenceError::TraceEventIdLengthMismatch {
            trace_events: 1,
            event_ids: 0,
        }
    );
}

#[test]
fn hh2_replay_equivalence_rejects_forged_non_contiguous_trace() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [decl("a", &[EffectKind::ClockRead], &["l1"])],
        [],
    )
    .unwrap();
    let mut forged = finalized_trace(
        "forged",
        &[(NondeterminismSource::TimerRead, b"1", 1, "clk")],
    );
    forged.events[0].sequence = 99;
    let err = checker
        .canonicalize_nondeterminism_trace(
            &forged,
            &ids(&["a"]),
            TraceComparisonGranularity::EventLevel,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        MazurkiewiczEquivalenceError::InvalidReplayTrace(ReplayError::NonContiguousSequence { .. })
    ));
}

#[test]
fn hh2_replay_operation_level_preserves_distinct_payloads_for_repeated_op_id() {
    let checker = MazurkiewiczEquivalenceChecker::from_declarations(
        [
            decl("op_read", &[EffectKind::FsRead], &["fs"]),
            decl("op_net", &[EffectKind::NetConnect], &["net"]),
        ],
        [],
    )
    .unwrap();
    let t_left = finalized_trace(
        "op-l",
        &[
            (NondeterminismSource::ResourceCheck, b"chunk-1", 1, "fs"),
            (NondeterminismSource::ExternalApiResponse, b"ping", 2, "net"),
            (NondeterminismSource::ResourceCheck, b"chunk-2", 3, "fs"),
        ],
    );
    let t_right = finalized_trace(
        "op-r",
        &[
            (NondeterminismSource::ExternalApiResponse, b"ping", 1, "net"),
            (NondeterminismSource::ResourceCheck, b"chunk-1", 2, "fs"),
            (NondeterminismSource::ResourceCheck, b"chunk-2", 3, "fs"),
        ],
    );
    let report = checker
        .verify_replay_equivalence(
            &t_left,
            &ids(&["op_read", "op_net", "op_read"]),
            &t_right,
            &ids(&["op_net", "op_read", "op_read"]),
            TraceComparisonGranularity::OperationLevel,
        )
        .unwrap();
    assert!(report.replay_equivalent);
    assert_eq!(report.replayed_event_count, 3);

    // Swapping the payloads of the two op_read occurrences must be refused!
    let t_swapped = finalized_trace(
        "op-swapped",
        &[
            (NondeterminismSource::ExternalApiResponse, b"ping", 1, "net"),
            (NondeterminismSource::ResourceCheck, b"chunk-2", 2, "fs"),
            (NondeterminismSource::ResourceCheck, b"chunk-1", 3, "fs"),
        ],
    );
    let refused = checker
        .verify_replay_equivalence(
            &t_left,
            &ids(&["op_read", "op_net", "op_read"]),
            &t_swapped,
            &ids(&["op_net", "op_read", "op_read"]),
            TraceComparisonGranularity::OperationLevel,
        )
        .unwrap();
    assert!(!refused.replay_equivalent);
    assert!(matches!(
        refused.refusal,
        Some(ReplayEquivalenceRefusal::CanonicalPayloadMismatch { .. })
    ));
}
