//! Public forensic operator coverage using the same graph as the query engine.

use std::collections::BTreeMap;

use frankenengine_engine::causation_graph_schema::*;
use frankenengine_engine::forensic_causation_operator::*;
use frankenengine_engine::forensic_query_api::*;
use frankenengine_engine::hash_tiers::{AuthenticityHash, ContentHash};
use frankenengine_engine::minimal_causal_set_inference::{CausalDependency, DecisionFactor};

fn node(id: u64, node_type: NodeType) -> CausationNode {
    CausationNode {
        id: NodeId(id),
        node_type,
        content_hash: ContentHash::compute(&id.to_le_bytes()),
        authenticity_hash: AuthenticityHash::compute_keyed(&id.to_le_bytes(), b"test graph"),
        timestamp_ns: id * 100,
        metadata: BTreeMap::new(),
    }
}

fn evidence(id: u64, magnitude: i64, confidence: u32) -> CausationNode {
    let hash = ContentHash::compute(format!("sample-{id}").as_bytes());
    node(
        id,
        NodeType::EvidenceAtom {
            dependency: CausalDependency {
                evidence_atom_id: format!("evidence_{id}"),
                evidence_type: "observation".to_owned(),
                influenced_factor: DecisionFactor::GuardrailActivation,
                influence_magnitude_millionths: magnitude,
                evidence_content_hash: hash,
            },
            evidence_hash: hash,
            confidence_millionths: confidence,
        },
    )
}

fn decision(id: u64, name: &str) -> CausationNode {
    node(
        id,
        NodeType::Decision {
            decision_id: name.to_owned(),
            factor: DecisionFactor::GuardrailActivation,
            context_hash: ContentHash::compute(name.as_bytes()),
            outcome: DecisionOutcome::Deny,
        },
    )
}

fn edge(id: u64, source: u64, target: u64, weight: u32) -> CausationEdge {
    CausationEdge {
        id: EdgeId(id),
        source: NodeId(source),
        target: NodeId(target),
        weight: InfluenceWeight::from_millionths(weight),
        causation_type: CausationType::Direct,
        content_hash: ContentHash::compute(&id.to_le_bytes()),
        timestamp_ns: target * 100,
        metadata: BTreeMap::new(),
    }
}

fn create_test_graph() -> CausationGraph {
    let mut graph = CausationGraph::new();
    for item in [
        evidence(1, 750_000, 900_000),
        evidence(2, 850_000, 800_000),
        decision(3, "decision_1"),
    ] {
        graph.add_node(item).unwrap();
    }
    for link in [edge(1, 1, 3, 750_000), edge(2, 2, 3, 850_000)] {
        graph.add_edge(link).unwrap();
    }
    graph
}

fn create_test_query_engine() -> ForensicQueryEngine {
    ForensicQueryEngine::new(create_test_graph())
}

fn create_test_operator_config() -> OperatorConfig {
    OperatorConfig {
        min_influence_threshold: InfluenceWeight::from_millionths(500_000),
        include_weak_influences: true,
        max_causal_depth: 10,
        enable_frankentui: true,
        verbosity_level: 2,
    }
}

fn create_test_subgraph() -> CausalSubgraph {
    create_test_query_engine()
        .extract_causal_subgraph(NodeId(3), 10)
        .unwrap()
}

fn operator() -> ForensicOperator {
    ForensicOperator::new(create_test_query_engine())
}

#[test]
fn test_forensic_operator_creation() {
    let config = operator()
        .investigate_decision("decision_1")
        .unwrap()
        .operator_config;
    assert_eq!(config.max_causal_depth, 10);
    assert_eq!(config.min_influence_threshold.millionths, 100_000);
    assert_eq!(config.verbosity_level, 1);
    assert!(config.enable_frankentui);
    assert!(!config.include_weak_influences);
}

#[test]
fn test_forensic_operator_with_custom_config() {
    let mut op =
        ForensicOperator::with_config(create_test_query_engine(), create_test_operator_config());
    let config = op
        .investigate_decision("decision_1")
        .unwrap()
        .operator_config;
    assert_eq!(config, create_test_operator_config());
    assert_eq!(config.max_causal_depth, 10);
    assert_eq!(config.min_influence_threshold.millionths, 500_000);
    assert_eq!(config.verbosity_level, 2);
    assert!(config.include_weak_influences);
}

#[test]
fn test_investigate_decision() {
    let op = &mut operator();
    let report = op.investigate_decision("decision_1").unwrap();
    assert_eq!(report.decision_id, "decision_1");
    assert!(report.investigation_timestamp_ns > 0);
    assert_eq!(report.causal_explanation.causal_summary.evidence_count, 2);
    assert_eq!(
        report
            .causal_explanation
            .causal_summary
            .aggregate_confidence_millionths,
        850_000
    );
    assert_eq!(
        report.interpretation.confidence_level,
        ConfidenceLevel::High
    );
    assert_eq!(report.interpretation.risk_level, RiskLevel::Critical);
    assert!(!report.interpretation.narrative.is_empty());
    assert_eq!(
        report.influence_analysis.ranked_influences[0].node_id,
        NodeId(2)
    );
    assert!(
        report
            .recommendations
            .iter()
            .any(|r| r.category == "Security Response" && !r.action_items.is_empty())
    );
    let reading = op
        .read_causation_subgraph(&report.causal_explanation.causal_subgraph)
        .unwrap();
    assert_eq!(reading.critical_paths.len(), 2);
    assert_eq!(report.frankentui_data.unwrap().nodes.len(), 3);
}

#[test]
fn test_investigate_decision_missing_node() {
    assert_eq!(
        operator().investigate_decision("unknown").unwrap_err(),
        OperatorError::QueryError(QueryError::DecisionNotFound("unknown".to_owned()))
    );
}

#[test]
fn investigation_preserves_size_failures_from_either_query() {
    // At depth zero the explanation fits. The full influence walk still
    // visits both evidence atoms and must fail with their actual count.
    for max_causal_depth in [0, 10] {
        let engine = ForensicQueryEngine::with_config(
            create_test_graph(),
            QueryEngineConfig {
                max_subgraph_size: 1,
                ..QueryEngineConfig::default()
            },
        );
        let mut op = ForensicOperator::with_config(
            engine,
            OperatorConfig {
                max_causal_depth,
                ..create_test_operator_config()
            },
        );
        assert_eq!(
            op.investigate_decision("decision_1").unwrap_err(),
            OperatorError::QueryError(QueryError::SubgraphTooLarge(3))
        );
    }
}

#[test]
fn test_read_causation_subgraph() {
    let reading = operator()
        .read_causation_subgraph(&create_test_subgraph())
        .unwrap();
    assert_eq!(reading.summary.total_evidence_count, 2);
    assert_eq!(reading.summary.total_decision_count, 1);
    assert_eq!(
        reading.summary.primary_causation_types,
        [CausationType::Direct]
    );
    assert_eq!(reading.summary.strongest_influence.millionths, 850_000);
    assert_eq!(reading.decision_chain.len(), 1);
    assert_eq!(reading.decision_chain[0].decision_id, "decision_1");
    assert_eq!(
        reading.decision_chain[0].preceding_evidence,
        [NodeId(1), NodeId(2)]
    );
    let paths = reading
        .critical_paths
        .iter()
        .map(|p| {
            (
                p.start_node.0,
                p.end_node.0,
                InfluenceWeight::from_f64(p.cumulative_influence).millionths,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(paths, [(1, 3, 750_000), (2, 3, 850_000)]);
    assert_eq!(
        InfluenceWeight::from_f64(reading.influence_breakdown["Direct"]).millionths,
        1_600_000
    );
}

#[test]
fn test_read_empty_subgraph() {
    let empty = CausalSubgraph {
        nodes: BTreeMap::new(),
        edges: BTreeMap::new(),
        root_nodes: Vec::new(),
        leaf_nodes: Vec::new(),
        total_influence: InfluenceWeight::ZERO,
    };
    let reading = operator().read_causation_subgraph(&empty).unwrap();
    assert!(reading.decision_chain.is_empty());
    assert!(reading.critical_paths.is_empty());
    assert!(reading.evidence_factors.is_empty());
    assert_eq!(reading.summary, CausalSummaryText::default());
}

#[test]
fn test_format_for_frankentui() {
    let ui = operator()
        .format_for_frankentui(&create_test_subgraph())
        .unwrap();
    assert_eq!(ui.nodes.len(), 3);
    assert_eq!(ui.edges.len(), 2);
    assert_eq!(ui.nodes[0].id, "1");
    assert_eq!(ui.nodes[0].label, "evidence_1");
    assert_eq!(ui.nodes[0].node_type, "evidence");
    assert_eq!(ui.edges[0].source, "1");
    assert_eq!(ui.edges[0].target, "3");
    assert_eq!(
        InfluenceWeight::from_f64(ui.edges[0].weight).millionths,
        750_000
    );
    assert_eq!(ui.layout_hints.algorithm, "hierarchical");
    assert_eq!(ui.layout_hints.root_nodes, ["1", "2"]);
    assert_eq!(ui.layout_hints.leaf_nodes, ["3"]);
}

#[test]
fn test_generate_investigation_report() {
    let mut op =
        ForensicOperator::with_config(create_test_query_engine(), create_test_operator_config());
    let text = op.generate_investigation_report("decision_1").unwrap();
    for expected in [
        "# Forensic Investigation Report: decision_1",
        "**Decision ID**: decision_1",
        "## Decision Summary",
        "## Operator Interpretation",
        "## Recommendations",
        "Aggregate confidence is 85.0%.",
        "from node 2 to node 3 has cumulative influence 0.850000",
    ] {
        assert!(text.contains(expected), "{expected} missing from {text}");
    }
    assert!(!text.contains("Query Execution Time"));
}

#[test]
fn test_report_verbosity_levels() {
    let render = |verbosity_level| {
        ForensicOperator::with_config(
            create_test_query_engine(),
            OperatorConfig {
                verbosity_level,
                ..create_test_operator_config()
            },
        )
        .generate_investigation_report("decision_1")
        .unwrap()
    };
    let brief = render(0);
    let detailed = render(2);
    assert!(!brief.contains("## Technical Details"));
    assert!(detailed.contains("## Technical Details"));
    assert!(detailed.len() > brief.len());
}

#[test]
fn test_operator_error_handling() {
    let mut graph = create_test_subgraph();
    graph.root_nodes.push(NodeId(999));
    let reading = operator().read_causation_subgraph(&graph).unwrap();
    assert_eq!(reading.critical_paths.len(), 2);
    assert!(
        reading
            .critical_paths
            .iter()
            .all(|p| p.start_node != NodeId(999))
    );
    graph.edges.insert(EdgeId(8), edge(8, 999, 3, 500_000));
    assert!(matches!(operator().read_causation_subgraph(&graph),
        Err(OperatorError::ReportGenerationError(reason)) if reason.contains("Missing endpoint")));
    graph.edges.insert(EdgeId(8), edge(8, 3, 1, 500_000));
    assert!(matches!(operator().read_causation_subgraph(&graph),
        Err(OperatorError::ReportGenerationError(reason)) if reason.contains("Cycle")));
}

#[test]
fn test_risk_level_assessment() {
    // Test risk level categorization
    assert!(matches!(
        RiskLevel::from_confidence(950_000),
        RiskLevel::Low
    ));
    assert!(matches!(
        RiskLevel::from_confidence(750_000),
        RiskLevel::Medium
    ));
    assert!(matches!(
        RiskLevel::from_confidence(450_000),
        RiskLevel::High
    ));
    assert!(matches!(
        RiskLevel::from_confidence(250_000),
        RiskLevel::Critical
    ));
}

#[test]
fn test_confidence_level_assessment() {
    // Test confidence level categorization
    assert!(matches!(
        ConfidenceLevel::from_value(950_000),
        ConfidenceLevel::High
    ));
    assert!(matches!(
        ConfidenceLevel::from_value(750_000),
        ConfidenceLevel::Medium
    ));
    assert!(matches!(
        ConfidenceLevel::from_value(450_000),
        ConfidenceLevel::Low
    ));
}

#[test]
fn test_influence_level_assessment() {
    // Test influence level categorization
    assert!(matches!(
        InfluenceLevel::from_weight(900_000),
        InfluenceLevel::Critical
    ));
    assert!(matches!(
        InfluenceLevel::from_weight(700_000),
        InfluenceLevel::High
    ));
    assert!(matches!(
        InfluenceLevel::from_weight(500_000),
        InfluenceLevel::Medium
    ));
    assert!(matches!(
        InfluenceLevel::from_weight(200_000),
        InfluenceLevel::Low
    ));
}

#[test]
fn test_temporal_ordering_analysis() {
    let mut graph = create_test_subgraph();
    // Two prerequisites become ready together. Visit those by timestamp.
    // The final decision must wait for both, despite its lower ID and clock.
    let mut earlier = decision(9, "first");
    earlier.timestamp_ns = 250;
    for n in [earlier, decision(8, "second")] {
        graph.nodes.insert(n.id, n);
    }
    for e in [
        edge(3, 1, 9, 900_000),
        edge(4, 9, 3, 950_000),
        edge(5, 1, 8, 920_000),
        edge(6, 8, 3, 800_000),
    ] {
        graph.edges.insert(e.id, e);
    }
    let reading = operator().read_causation_subgraph(&graph).unwrap();
    let ids = reading
        .decision_chain
        .iter()
        .map(|s| s.node_id.0)
        .collect::<Vec<_>>();
    assert_eq!(ids, [9, 8, 3]);
    assert_eq!(reading.decision_chain[0].preceding_evidence, [NodeId(1)]);
    assert_eq!(reading.decision_chain[1].preceding_evidence, [NodeId(1)]);
    assert_eq!(
        reading.decision_chain[2].preceding_evidence,
        [NodeId(1), NodeId(2)]
    );
    assert_eq!(reading.critical_paths.len(), 2);
    let path = &reading.critical_paths[0];
    assert_eq!((path.start_node, path.end_node), (NodeId(1), NodeId(3)));
    // Max of 0.750, 0.9*0.95 and 0.92*0.8.
    assert_eq!(
        InfluenceWeight::from_f64(path.cumulative_influence).millionths,
        855_000
    );
}

#[test]
fn disconnected_components_and_isolated_nodes_never_form_paths() {
    let mut graph = create_test_subgraph();
    let aggregate = node(
        4,
        NodeType::AggregateInfluence {
            source_nodes: vec![NodeId(5)],
            total_weight: InfluenceWeight::from_millionths(333_333),
            method: AggregationMethod::Max,
        },
    );
    for n in [
        aggregate,
        evidence(5, 333_333, 800_000),
        decision(6, "other"),
        decision(7, "isolated"),
    ] {
        graph.nodes.insert(n.id, n);
    }
    graph.root_nodes.extend([NodeId(5), NodeId(7)]);
    graph.leaf_nodes.extend([NodeId(6), NodeId(7)]);
    graph.edges.insert(EdgeId(3), edge(3, 5, 4, 333_333));
    graph.edges.insert(EdgeId(4), edge(4, 4, 6, 500_000));
    let reading = operator().read_causation_subgraph(&graph).unwrap();
    let pairs = reading
        .critical_paths
        .iter()
        .map(|p| {
            (
                p.start_node.0,
                p.end_node.0,
                InfluenceWeight::from_f64(p.cumulative_influence).millionths,
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(pairs, [(1, 3, 750_000), (2, 3, 850_000), (5, 6, 166_667)]);
    assert_eq!(reading.decision_chain[1].preceding_evidence, [NodeId(5)]);
    assert!(reading.decision_chain[2].preceding_evidence.is_empty());
}

#[test]
fn test_evidence_quality_impact() {
    let mut subgraph = create_test_subgraph();
    let high = operator().read_causation_subgraph(&subgraph).unwrap();
    assert_eq!(high.summary.confidence_assessment, ConfidenceLevel::High);
    subgraph
        .nodes
        .insert(NodeId(1), evidence(1, -30_000, 100_000));
    let low = operator().read_causation_subgraph(&subgraph).unwrap();
    assert_eq!(low.summary.confidence_assessment, ConfidenceLevel::Low);
    assert_eq!(
        low.evidence_factors[0].confidence_level,
        ConfidenceLevel::Low
    );
    assert_eq!(low.evidence_factors[0].influence_level, InfluenceLevel::Low);
    assert_eq!(
        low.evidence_factors[1].confidence_level,
        ConfidenceLevel::High
    );
    assert_eq!(
        low.decision_chain[0].preceding_evidence,
        [NodeId(1), NodeId(2)]
    );
}

#[test]
fn test_counterfactual_analysis_integration() {
    let mut op = ForensicOperator::with_config(
        create_test_query_engine(),
        OperatorConfig {
            max_causal_depth: 2,
            ..create_test_operator_config()
        },
    );
    let report = op.investigate_decision("decision_1").unwrap();
    let review = report
        .recommendations
        .iter()
        .find(|r| r.category == "Counterfactual review")
        .unwrap();
    assert!(
        review
            .description
            .contains("evidence node 2 (observed weight 0.850000)")
    );
    assert!(review.action_items[0].contains("Re-evaluate the original policy"));
    // Only observed evidence can justify an omission recommendation.
    let mut shallow = ForensicOperator::with_config(
        create_test_query_engine(),
        OperatorConfig {
            max_causal_depth: 0,
            ..create_test_operator_config()
        },
    );
    let report = shallow.investigate_decision("decision_1").unwrap();
    assert!(
        report
            .recommendations
            .iter()
            .all(|r| r.category != "Counterfactual review")
    );
}

#[test]
fn test_frankentui_layout_optimization() {
    let ui = operator()
        .format_for_frankentui(&create_test_subgraph())
        .unwrap();
    assert_eq!(ui.layout_hints.algorithm, "hierarchical");
    assert_eq!(ui.layout_hints.root_nodes, ["1", "2"]);
    assert_eq!(ui.layout_hints.leaf_nodes, ["3"]);
    let last = ui
        .nodes
        .iter()
        .find(|node| node.node_type == "decision")
        .unwrap();
    assert_eq!(last.id, "3");
    assert_eq!(last.size, "large");
    assert_eq!(last.metadata["outcome"], "Deny");
    let mut no_ui = ForensicOperator::with_config(
        create_test_query_engine(),
        OperatorConfig {
            enable_frankentui: false,
            ..create_test_operator_config()
        },
    );
    assert!(
        no_ui
            .investigate_decision("decision_1")
            .unwrap()
            .frankentui_data
            .is_none()
    );
}

#[test]
fn test_operator_schema_constants() {
    // Verify schema constants are properly defined
    assert_eq!(
        OPERATOR_SURFACE_SCHEMA_VERSION,
        "franken-engine.forensic-operator.v1"
    );
    assert_eq!(OPERATOR_SURFACE_COMPONENT, "forensic_causation_operator");
    assert_eq!(OPERATOR_SURFACE_POLICY_ID, "FF-4");
}

#[test]
fn test_report_serialization() {
    let query_engine = create_test_query_engine();
    let mut operator = ForensicOperator::new(query_engine);

    let report = operator.investigate_decision("decision_1").unwrap();

    // Test that report can be serialized (all fields implement serde traits)
    let serialized = serde_json::to_string(&report);
    assert!(serialized.is_ok());

    // Test deserialization
    let deserialized: Result<InvestigationReport, _> = serde_json::from_str(&serialized.unwrap());
    assert!(deserialized.is_ok());

    let restored_report = deserialized.unwrap();
    assert_eq!(restored_report.decision_id, report.decision_id);
    assert_eq!(restored_report, report);
}
