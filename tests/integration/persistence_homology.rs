//! Integration tests for persistence homology computation.

use std::collections::BTreeMap;

use frankenengine_engine::causation_graph_schema::*;
use frankenengine_engine::hash_tiers::{AuthenticityHash, ContentHash};
use frankenengine_engine::minimal_causal_set_inference::{CausalDependency, DecisionFactor};
use frankenengine_engine::persistence_homology::*;

const START: u64 = 1_640_995_200_000_000_000;
const SECOND: u64 = 1_000_000_000;

fn evidence(id: u64, confidence: u32) -> CausationNode {
    let evidence_hash = ContentHash::compute(format!("evidence_{id}").as_bytes());
    let content_hash = ContentHash::compute(format!("node_{id}").as_bytes());
    CausationNode {
        id: NodeId(id),
        node_type: NodeType::EvidenceAtom {
            dependency: CausalDependency {
                evidence_atom_id: format!("atom-{id}"),
                evidence_type: "policy".to_owned(),
                influenced_factor: DecisionFactor::GuardrailActivation,
                influence_magnitude_millionths: i64::from(confidence),
                evidence_content_hash: evidence_hash,
            },
            evidence_hash,
            confidence_millionths: confidence,
        },
        content_hash,
        authenticity_hash: AuthenticityHash::compute_keyed(b"node", content_hash.as_bytes()),
        timestamp_ns: START + (id - 1) * 10 * SECOND,
        metadata: BTreeMap::new(),
    }
}

fn edge(id: u64, source: u64, target: u64, weight: u32) -> CausationEdge {
    CausationEdge {
        id: EdgeId(id),
        source: NodeId(source),
        target: NodeId(target),
        weight: InfluenceWeight::from_millionths(weight),
        causation_type: CausationType::Direct,
        content_hash: ContentHash::compute(format!("edge_{id}").as_bytes()),
        timestamp_ns: START + (13 + id * 2) * SECOND,
        metadata: BTreeMap::new(),
    }
}

fn evidence_graph(count: u64, confidence: u32) -> CausationGraph {
    let mut graph = CausationGraph::new();
    for id in 1..=count {
        graph.add_node(evidence(id, confidence)).unwrap();
    }
    graph
}

fn create_test_graph() -> CausationGraph {
    let mut graph = CausationGraph::new();
    graph.add_node(evidence(1, 900_000)).unwrap();
    graph.add_node(evidence(2, 800_000)).unwrap();
    graph
        .add_node(CausationNode {
            node_type: NodeType::Decision {
                decision_id: "decision_1".to_owned(),
                factor: DecisionFactor::GuardrailActivation,
                context_hash: ContentHash::compute(b"decision_context"),
                outcome: DecisionOutcome::Allow,
            },
            ..evidence(3, 900_000)
        })
        .unwrap();
    graph.add_edge(edge(1, 1, 3, 700_000)).unwrap();
    graph.add_edge(edge(2, 2, 3, 600_000)).unwrap();
    graph
}

fn create_multi_component_graph() -> CausationGraph {
    let mut graph = evidence_graph(6, 800_000);
    graph.add_edge(edge(1, 1, 2, 500_000)).unwrap();
    graph.add_edge(edge(2, 2, 3, 600_000)).unwrap();
    graph
        .add_edge(CausationEdge {
            causation_type: CausationType::Indirect,
            ..edge(3, 4, 5, 400_000)
        })
        .unwrap();
    graph
}

fn create_cyclic_graph() -> CausationGraph {
    // The undirected 1-skeleton has a cycle. The causal graph must stay a DAG.
    let mut graph = evidence_graph(3, 800_000);
    graph.add_edge(edge(1, 1, 2, 700_000)).unwrap();
    graph.add_edge(edge(2, 2, 3, 710_000)).unwrap();
    assert_eq!(
        graph.add_edge(edge(3, 3, 1, 720_000)),
        Err(GraphError::CycleDetected(NodeId(3), NodeId(1)))
    );
    graph.add_edge(edge(3, 1, 3, 720_000)).unwrap();
    graph
}

fn chain(count: u64) -> CausationGraph {
    let mut graph = evidence_graph(count, 800_000);
    for id in 1..count {
        graph
            .add_edge(edge(id, id, id + 1, 500_000 + id as u32 * 10_000))
            .unwrap();
    }
    graph
}

#[test]
fn test_persistence_computer_creation() {
    let computer = PersistenceComputer::new();
    assert_eq!(computer.config().max_dimension, 1);
    assert_eq!(computer.config().filter_type, FilterType::InfluenceWeight);

    let custom_config = PersistenceConfig {
        max_dimension: 2,
        persistence_threshold: FilterValue::from_millionths(5_000),
        filter_type: FilterType::Temporal,
        detect_cycles: false,
    };

    let custom_computer = PersistenceComputer::with_config(custom_config.clone());
    assert_eq!(custom_computer.config(), &custom_config);
}

#[test]
fn test_basic_persistence_computation() {
    let graph = create_test_graph();
    let computer = PersistenceComputer::new();

    let result = computer.compute_diagram(&graph);
    assert!(result.is_ok());

    let diagram = result.unwrap();

    // Verify basic properties
    assert_eq!(diagram.schema_version, PERSISTENCE_DIAGRAM_SCHEMA_VERSION);
    assert!(!diagram.bars.is_empty());
    assert_eq!(diagram.computation_metadata.node_count, 3);
    assert_eq!(diagram.computation_metadata.edge_count, 2);
    assert_eq!(diagram.computation_metadata.algorithm, "ripser-style");

    // Should have content hash
    assert_ne!(diagram.content_hash.as_bytes(), &[0u8; 32]);
}

#[test]
fn test_multi_component_persistence() {
    let graph = create_multi_component_graph();
    let computer = PersistenceComputer::new();

    let diagram = computer.compute_diagram(&graph).unwrap();

    // Should have multiple 0-dimensional features (connected components)
    let zero_dim_bars: Vec<_> = diagram
        .bars
        .iter()
        .filter(|bar| bar.dimension == 0)
        .collect();

    assert_eq!(zero_dim_bars.len(), 6);
    let mut survivors = BTreeMap::new();
    for bar in zero_dim_bars.iter().filter(|bar| bar.is_infinite()) {
        let FeatureRepresentative::Component { root_node, nodes } = &bar.representative else {
            panic!("wrong representative for H0");
        };
        let mut members: Vec<_> = nodes.iter().map(|n| n.0).collect();
        members.sort_unstable();
        assert!(survivors.insert(root_node.0, members).is_none());
    }
    assert_eq!(
        survivors,
        BTreeMap::from([(1, vec![1, 2, 3]), (4, vec![4, 5]), (6, vec![6])])
    );

    // Verify metadata
    assert_eq!(diagram.computation_metadata.node_count, 6);
    assert_eq!(diagram.computation_metadata.edge_count, 3);

    // Should have feature counts
    let feature_counts = &diagram.computation_metadata.feature_counts;
    assert!(feature_counts.contains_key(&0)); // 0-dimensional features
}

#[test]
fn test_cyclic_graph_persistence() {
    let graph = create_cyclic_graph();

    let config = PersistenceConfig {
        max_dimension: 1,
        persistence_threshold: FilterValue::from_millionths(1_000),
        filter_type: FilterType::InfluenceWeight,
        detect_cycles: true,
    };

    let computer = PersistenceComputer::with_config(config);
    let diagram = computer.compute_diagram(&graph).unwrap();

    // Should detect cycles (1-dimensional features)
    let one_dim_bars: Vec<_> = diagram
        .bars
        .iter()
        .filter(|bar| bar.dimension == 1)
        .collect();

    assert_eq!(one_dim_bars.len(), 1);
    assert_eq!(one_dim_bars[0].birth.millionths, 300_000);
    assert!(one_dim_bars[0].is_infinite());
    assert_eq!(
        one_dim_bars[0].representative,
        FeatureRepresentative::Cycle {
            edges: vec![EdgeId(3), EdgeId(2), EdgeId(1)],
            cycle_weight: InfluenceWeight::from_millionths(2_130_000),
        }
    );
    let zero_dim_bars: Vec<_> = diagram
        .bars
        .iter()
        .filter(|bar| bar.dimension == 0)
        .collect();
    assert_eq!(zero_dim_bars.len(), 3);
    assert_eq!(zero_dim_bars.iter().filter(|b| b.is_infinite()).count(), 1);

    assert_eq!(diagram.computation_metadata.node_count, 3);
    assert_eq!(diagram.computation_metadata.edge_count, 3);
}

#[test]
fn test_persistence_bar_properties() {
    let graph = create_test_graph();
    let computer = PersistenceComputer::new();
    let diagram = computer.compute_diagram(&graph).unwrap();

    for bar in &diagram.bars {
        // Basic validity checks
        assert!(bar.birth <= bar.death.unwrap_or(FilterValue::MAX));

        if let Some(persistence) = bar.persistence() {
            assert!(persistence >= computer.config().persistence_threshold);
        }

        let midpoint = bar.midpoint();
        assert!(midpoint >= bar.birth);

        // Verify representative structure
        match &bar.representative {
            FeatureRepresentative::Component { root_node, nodes } => {
                assert!(nodes.contains(root_node));
                assert!(!nodes.is_empty());
            }
            FeatureRepresentative::Cycle {
                edges,
                cycle_weight,
            } => {
                assert!(!edges.is_empty());
                assert!(cycle_weight.millionths > 0);
            }
        }
    }
}

#[test]
fn test_filter_value_operations() {
    let val1 = FilterValue::from_f64(0.3);
    let val2 = FilterValue::from_millionths(300_000);
    let val3 = FilterValue::from_f64(0.7);

    assert_eq!(val1, val2);
    assert!(val1 < val3);
    assert_eq!(val1.to_f64(), 0.3);

    assert!(FilterValue::ZERO < val1);
    assert!(val1 < FilterValue::MAX);
}

#[test]
fn test_different_filter_types() {
    let graph = create_test_graph();

    let filter_types = vec![
        FilterType::InfluenceWeight,
        FilterType::Temporal,
        FilterType::GraphDistance,
        FilterType::Combined,
    ];

    for filter_type in filter_types {
        let config = PersistenceConfig {
            max_dimension: 1,
            persistence_threshold: FilterValue::from_millionths(1_000),
            filter_type,
            detect_cycles: true,
        };

        let computer = PersistenceComputer::with_config(config);
        let result = computer.compute_diagram(&graph);

        assert!(result.is_ok(), "Failed with filter type {:?}", filter_type);

        let diagram = result.unwrap();
        assert!(!diagram.bars.is_empty());
        assert_eq!(diagram.computation_metadata.node_count, 3);
    }
}

#[test]
fn test_persistence_threshold_filtering() {
    let graph = create_test_graph();

    // Low threshold - should include more bars
    let low_threshold_config = PersistenceConfig {
        persistence_threshold: FilterValue::from_millionths(1_000),
        ..PersistenceConfig::default()
    };

    let low_computer = PersistenceComputer::with_config(low_threshold_config);
    let low_diagram = low_computer.compute_diagram(&graph).unwrap();

    // High threshold - should include fewer bars
    let high_threshold_config = PersistenceConfig {
        persistence_threshold: FilterValue::from_millionths(500_000),
        ..PersistenceConfig::default()
    };

    let high_computer = PersistenceComputer::with_config(high_threshold_config);
    let high_diagram = high_computer.compute_diagram(&graph).unwrap();

    assert_eq!(low_diagram.bars.len(), 3);
    assert_eq!(high_diagram.bars.len(), 1);
    assert!(high_diagram.bars[0].is_infinite());
}

#[test]
fn test_persistence_diagram_determinism() {
    let graph = create_test_graph();
    let computer = PersistenceComputer::new();

    let diagram1 = computer.compute_diagram(&graph).unwrap();
    let diagram2 = computer.compute_diagram(&graph).unwrap();

    // Should produce identical results (deterministic)
    assert_eq!(diagram1.bars.len(), diagram2.bars.len());
    assert_eq!(diagram1.content_hash, diagram2.content_hash);

    for (bar1, bar2) in diagram1.bars.iter().zip(diagram2.bars.iter()) {
        assert_eq!(bar1.birth, bar2.birth);
        assert_eq!(bar1.death, bar2.death);
        assert_eq!(bar1.dimension, bar2.dimension);
        assert_eq!(bar1.feature_weight, bar2.feature_weight);
    }
}

#[test]
fn test_empty_graph_handling() {
    let empty_graph = CausationGraph::new();
    let computer = PersistenceComputer::new();

    let result = computer.compute_diagram(&empty_graph);
    assert!(result.is_ok());

    let diagram = result.unwrap();
    assert!(diagram.bars.is_empty());
    assert_eq!(diagram.computation_metadata.node_count, 0);
    assert_eq!(diagram.computation_metadata.edge_count, 0);
}

#[test]
fn component_elders_survive_rank_changes_and_threshold_filtering() {
    let mut graph = evidence_graph(5, 800_000);
    // Node 3 becomes a rank-one root, then attaches to the older 2 and 1.
    // It must never become the persistent representative of those merges.
    for (id, (a, b)) in [(3, 4), (2, 3), (1, 4), (1, 5)].into_iter().enumerate() {
        graph
            .add_edge(edge(id as u64 + 1, a, b, 950_000 - 50_000 * id as u32))
            .unwrap();
    }
    let diagram = PersistenceComputer::with_config(PersistenceConfig {
        persistence_threshold: FilterValue::from_millionths(150_000),
        ..Default::default()
    })
    .compute_diagram(&graph)
    .unwrap();
    assert_eq!(diagram.bars.len(), 3);
    let members = |bar: &PersistenceBar| {
        let FeatureRepresentative::Component { root_node, nodes } = &bar.representative else {
            panic!("chain has no cycle");
        };
        let mut ids: Vec<_> = nodes.iter().map(|n| n.0).collect();
        ids.sort_unstable();
        (root_node.0, ids, bar.death.map(|d| d.millionths))
    };
    assert_eq!(members(&diagram.bars[0]), (1, vec![1, 2, 3, 4, 5], None));
    assert_eq!(members(&diagram.bars[1]), (2, vec![2, 3, 4], Some(150_000)));
    assert_eq!(members(&diagram.bars[2]), (5, vec![5], Some(200_000)));
}

#[test]
fn filtration_respects_endpoints_order_and_dimension_limit() {
    let compute = |graph: &CausationGraph, filter_type, max_dimension, detect_cycles| {
        PersistenceComputer::with_config(PersistenceConfig {
            filter_type,
            max_dimension,
            detect_cycles,
            persistence_threshold: FilterValue::ZERO,
        })
        .compute_diagram(graph)
    };
    let graph = create_test_graph();
    let points = |filter| {
        compute(&graph, filter, 1, true)
            .unwrap()
            .bars
            .into_iter()
            .map(|bar| (bar.birth.millionths, bar.death.map(|d| d.millionths)))
            .collect::<Vec<_>>()
    };
    // Both earlier observations refer to a decision at the last timestamp.
    assert_eq!(
        points(FilterType::Temporal),
        [
            (0, None),
            (500_000, Some(1_000_000)),
            (1_000_000, Some(1_000_000))
        ]
    );
    assert_eq!(
        points(FilterType::GraphDistance),
        [(0, None), (0, Some(1_000_000)), (500_000, Some(1_000_000))]
    );
    assert_eq!(
        points(FilterType::Combined),
        [
            (0, None),
            (166_666, Some(750_000)),
            (500_000, Some(683_333))
        ]
    );
    let triangle = create_cyclic_graph();
    for (dimension, cycles) in [(0, true), (1, false)] {
        let diagram = compute(&triangle, FilterType::InfluenceWeight, dimension, cycles).unwrap();
        assert_eq!(
            diagram.computation_metadata.feature_counts,
            BTreeMap::from([(0, 3)])
        );
    }
    let mut invalid = graph;
    invalid.edges.get_mut(&EdgeId(1)).unwrap().target = NodeId(42);
    assert!(matches!(
        compute(&invalid, FilterType::InfluenceWeight, 1, true),
        Err(PersistenceError::InvalidGraph(_))
    ));
}

#[test]
fn test_single_node_graph() {
    let graph = evidence_graph(1, 800_000);

    let computer = PersistenceComputer::new();
    let diagram = computer.compute_diagram(&graph).unwrap();

    // Should have exactly one 0-dimensional feature
    assert!(!diagram.bars.is_empty());
    assert_eq!(diagram.computation_metadata.node_count, 1);
    assert_eq!(diagram.computation_metadata.edge_count, 0);

    let zero_dim_count = diagram.bars.iter().filter(|bar| bar.dimension == 0).count();
    assert_eq!(zero_dim_count, 1);
}

#[test]
fn test_computation_metadata() {
    let graph = create_test_graph();
    let computer = PersistenceComputer::new();
    let diagram = computer.compute_diagram(&graph).unwrap();

    let metadata = &diagram.computation_metadata;

    // Verify metadata fields
    assert_eq!(metadata.algorithm, "ripser-style");
    assert_eq!(metadata.node_count, 3);
    assert_eq!(metadata.edge_count, 2);
    assert!(metadata.computation_time_us > 0);

    // Should have feature counts
    assert!(!metadata.feature_counts.is_empty());

    // Filter range should be valid
    let (min_val, max_val) = metadata.filter_range;
    assert_eq!((min_val.millionths, max_val.millionths), (0, 400_000));
}

#[test]
fn test_bar_ordering_determinism() {
    let graph = create_multi_component_graph();
    let computer = PersistenceComputer::new();
    let diagram = computer.compute_diagram(&graph).unwrap();

    // Verify bars are properly ordered
    for i in 1..diagram.bars.len() {
        let prev = &diagram.bars[i - 1];
        let curr = &diagram.bars[i];

        // Should be ordered by (birth, death, dimension)
        assert!(
            (prev.birth, prev.death, prev.dimension) <= (curr.birth, curr.death, curr.dimension)
        );
    }
}

#[test]
fn test_infinite_persistence_bars() {
    let graph = create_test_graph();

    // Use configuration that tends to create infinite bars
    let config = PersistenceConfig {
        max_dimension: 1,
        persistence_threshold: FilterValue::from_millionths(1_000),
        filter_type: FilterType::InfluenceWeight,
        detect_cycles: true,
    };

    let computer = PersistenceComputer::with_config(config);
    let diagram = computer.compute_diagram(&graph).unwrap();

    // Check if any bars are infinite
    let infinite_bars: Vec<_> = diagram
        .bars
        .iter()
        .filter(|bar| bar.is_infinite())
        .collect();

    assert_eq!(infinite_bars.len(), 1);
    for bar in &infinite_bars {
        assert!(bar.is_infinite());
        assert!(bar.persistence().is_none());
        assert_eq!(bar.midpoint(), bar.birth);
    }
}

#[test]
fn test_feature_representative_types() {
    let graph = create_cyclic_graph();
    let computer = PersistenceComputer::new();
    let diagram = computer.compute_diagram(&graph).unwrap();

    let mut has_component = false;
    let mut has_cycle = false;

    for bar in &diagram.bars {
        match &bar.representative {
            FeatureRepresentative::Component { root_node, nodes } => {
                has_component = true;
                assert!(!nodes.is_empty());
                assert!(nodes.contains(root_node));
            }
            FeatureRepresentative::Cycle {
                edges,
                cycle_weight,
            } => {
                has_cycle = true;
                assert!(!edges.is_empty());
                assert!(cycle_weight.millionths > 0);
            }
        }
    }

    assert!(has_component && has_cycle);
}

#[test]
fn test_content_hash_consistency() {
    let graph = create_test_graph();
    let computer = PersistenceComputer::new();

    let diagram1 = computer.compute_diagram(&graph).unwrap();
    let diagram2 = computer.compute_diagram(&graph).unwrap();

    // Content hashes should be identical for identical inputs
    assert_eq!(diagram1.content_hash, diagram2.content_hash);

    // Content hash should not be all zeros
    assert_ne!(diagram1.content_hash.as_bytes(), &[0u8; 32]);
}

#[test]
fn test_persistence_config_validation() {
    // Test various configuration parameters
    let configs = vec![
        PersistenceConfig {
            max_dimension: 0,
            persistence_threshold: FilterValue::ZERO,
            filter_type: FilterType::InfluenceWeight,
            detect_cycles: false,
        },
        PersistenceConfig {
            max_dimension: 3,
            persistence_threshold: FilterValue::from_millionths(100_000),
            filter_type: FilterType::Temporal,
            detect_cycles: true,
        },
    ];

    let graph = create_test_graph();

    for config in configs {
        let computer = PersistenceComputer::with_config(config);
        let result = computer.compute_diagram(&graph);
        assert!(result.is_ok());
    }
}

#[test]
fn test_large_graph_performance() {
    let graph = chain(10);

    let computer = PersistenceComputer::new();
    let start = std::time::Instant::now();
    let diagram = computer.compute_diagram(&graph).unwrap();
    let duration = start.elapsed();

    // Should complete in reasonable time
    assert!(duration.as_millis() < 1000); // Less than 1 second

    // Verify result
    assert_eq!(diagram.computation_metadata.node_count, 10);
    assert_eq!(diagram.computation_metadata.edge_count, 9);
    assert!(!diagram.bars.is_empty());
}

// ---------------------------------------------------------------------------
// Wasserstein Distance Integration Tests
// ---------------------------------------------------------------------------

#[test]
fn test_wasserstein_distance_identical_graphs() {
    let graph = create_test_graph();
    let computer = PersistenceComputer::new();

    let diagram1 = computer.compute_diagram(&graph).unwrap();
    let diagram2 = computer.compute_diagram(&graph).unwrap();

    let distance = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
    assert_eq!(distance, WassersteinDistance::ZERO);
}

#[test]
fn test_wasserstein_distance_different_graphs() {
    let graph1 = create_test_graph();
    let graph2 = create_multi_component_graph();

    let computer = PersistenceComputer::new();
    let diagram1 = computer.compute_diagram(&graph1).unwrap();
    let diagram2 = computer.compute_diagram(&graph2).unwrap();

    let distance = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
    assert!(distance > WassersteinDistance::ZERO);

    // Test symmetry
    let distance_reverse = wasserstein_distance(&diagram2, &diagram1, 2).unwrap();
    assert_eq!(distance, distance_reverse);
}

#[test]
fn test_wasserstein_distance_vs_empty_graph() {
    let graph = create_test_graph();
    let empty_graph = CausationGraph::new();

    let computer = PersistenceComputer::new();
    let diagram = computer.compute_diagram(&graph).unwrap();
    let empty_diagram = computer.compute_diagram(&empty_graph).unwrap();

    let distance = wasserstein_distance(&diagram, &empty_diagram, 2).unwrap();
    assert!(distance > WassersteinDistance::ZERO);

    // Lifetime vector [0.3, 0.4, 1] has squared length 1.25.
    assert_eq!(distance.millionths, 1_118_033);
}

#[test]
fn test_wasserstein_distance_cyclic_vs_acyclic() {
    let cyclic_graph = create_cyclic_graph();
    let acyclic_graph = create_test_graph();

    let computer = PersistenceComputer::new();
    let cyclic_diagram = computer.compute_diagram(&cyclic_graph).unwrap();
    let acyclic_diagram = computer.compute_diagram(&acyclic_graph).unwrap();

    let distance = wasserstein_distance(&cyclic_diagram, &acyclic_diagram, 2).unwrap();
    assert_eq!(distance.millionths, 1_006_230);
}

#[test]
fn test_wasserstein_distance_different_orders() {
    let graph1 = create_test_graph();
    let graph2 = create_multi_component_graph();

    let computer = PersistenceComputer::new();
    let diagram1 = computer.compute_diagram(&graph1).unwrap();
    let diagram2 = computer.compute_diagram(&graph2).unwrap();

    let distance_l1 = wasserstein_distance(&diagram1, &diagram2, 1).unwrap();
    let distance_l2 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
    let distance_l3 = wasserstein_distance(&diagram1, &diagram2, 3).unwrap();

    // Sorted, zero-padded lifetime deltas are 0.4, 0.5, 0.6, 0.7, 0.6 and 0.
    assert_eq!(distance_l1.millionths, 2_800_000);
    assert_eq!(distance_l2.millionths, 1_272_792);
    assert_eq!(distance_l3.millionths, 987_853);
}

#[test]
fn test_wasserstein_distance_triangle_inequality() {
    let graph1 = create_test_graph();
    let graph2 = create_multi_component_graph();
    let graph3 = create_cyclic_graph();

    let computer = PersistenceComputer::new();
    let diagram1 = computer.compute_diagram(&graph1).unwrap();
    let diagram2 = computer.compute_diagram(&graph2).unwrap();
    let diagram3 = computer.compute_diagram(&graph3).unwrap();

    let d12 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
    let d23 = wasserstein_distance(&diagram2, &diagram3, 2).unwrap();
    let d13 = wasserstein_distance(&diagram1, &diagram3, 2).unwrap();

    // Triangle inequality: d(1,3) <= d(1,2) + d(2,3)
    assert!(d13.millionths <= d12.millionths.saturating_add(d23.millionths));
}

#[test]
fn test_wasserstein_distance_determinism() {
    let graph1 = create_test_graph();
    let graph2 = create_multi_component_graph();

    let computer = PersistenceComputer::new();
    let diagram1 = computer.compute_diagram(&graph1).unwrap();
    let diagram2 = computer.compute_diagram(&graph2).unwrap();

    // Compute distance multiple times
    let distances: Vec<_> = (0..5)
        .map(|_| wasserstein_distance(&diagram1, &diagram2, 2).unwrap())
        .collect();

    // All distances should be identical (deterministic)
    for distance in &distances[1..] {
        assert_eq!(*distance, distances[0]);
    }
}

#[test]
fn test_wasserstein_distance_filtration_types() {
    let graph = create_test_graph();

    let filter_types = vec![
        FilterType::InfluenceWeight,
        FilterType::Temporal,
        FilterType::GraphDistance,
        FilterType::Combined,
    ];

    let mut diagrams = Vec::new();

    for filter_type in filter_types {
        let config = PersistenceConfig {
            max_dimension: 1,
            persistence_threshold: FilterValue::from_millionths(1_000),
            filter_type,
            detect_cycles: true,
        };

        let computer = PersistenceComputer::with_config(config);
        let diagram = computer.compute_diagram(&graph).unwrap();
        diagrams.push(diagram);
    }

    // Compare diagrams from different filtrations
    for i in 0..diagrams.len() {
        for j in i + 1..diagrams.len() {
            let distance = wasserstein_distance(&diagrams[i], &diagrams[j], 2);
            assert!(distance.is_ok());

            let dist_val = distance.unwrap();
            assert!(dist_val > WassersteinDistance::ZERO);
        }
    }
}

#[test]
fn test_wasserstein_distance_large_graphs() {
    let graph1 = chain(8);
    let mut graph2 = evidence_graph(8, 750_000);
    for id in 2..=8 {
        graph2.add_edge(edge(id - 1, 1, id, 600_000)).unwrap();
    }

    let computer = PersistenceComputer::new();
    let diagram1 = computer.compute_diagram(&graph1).unwrap();
    let diagram2 = computer.compute_diagram(&graph2).unwrap();

    let start = std::time::Instant::now();
    let distance = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
    let duration = start.elapsed();

    // Should complete in reasonable time
    assert!(duration.as_millis() < 500); // Less than 0.5 seconds

    assert_eq!(distance.millionths, 167_332);
}

#[test]
fn test_wasserstein_distance_error_handling() {
    let diagram1 = create_test_persistence_diagram_for_wasserstein();
    let diagram2 = create_different_persistence_diagram_for_wasserstein();

    // Invalid order should return error
    let result = wasserstein_distance(&diagram1, &diagram2, 0);
    assert!(result.is_err());

    // Valid orders should work
    for p in 1..=5 {
        let result = wasserstein_distance(&diagram1, &diagram2, p);
        assert!(result.is_ok());
    }
}

#[test]
fn test_wasserstein_distance_known_values() {
    // Create diagrams with known simple structure for hand-computed answers
    let simple_diagram1 = create_simple_persistence_diagram(vec![
        (100_000, Some(300_000)), // Bar from 0.1 to 0.3 (persistence = 0.2)
    ]);

    let simple_diagram2 = create_simple_persistence_diagram(vec![
        (200_000, Some(400_000)), // Bar from 0.2 to 0.4 (persistence = 0.2)
    ]);

    let distance = wasserstein_distance(&simple_diagram1, &simple_diagram2, 2).unwrap();

    // Distance between (0.1,0.3) and (0.2,0.4) = sqrt((0.1)^2 + (0.1)^2) = sqrt(0.02) ≈ 0.141421
    assert_eq!(distance.millionths, 141_421);
}

#[test]
fn test_wasserstein_distance_pairwise_comparison() {
    // Create multiple different graphs for pairwise comparison
    let graphs = [
        create_test_graph(),
        create_multi_component_graph(),
        create_cyclic_graph(),
    ];

    let computer = PersistenceComputer::new();
    let diagrams: Vec<_> = graphs
        .iter()
        .map(|g| computer.compute_diagram(g).unwrap())
        .collect();

    // Test all pairwise distances
    for i in 0..diagrams.len() {
        for j in 0..diagrams.len() {
            let distance = wasserstein_distance(&diagrams[i], &diagrams[j], 2).unwrap();

            if i == j {
                // Distance to self should be zero
                assert_eq!(distance, WassersteinDistance::ZERO);
            } else {
                // Distance between different diagrams should be positive
                assert!(distance > WassersteinDistance::ZERO);
            }
        }
    }
}

#[test]
fn transport_beats_greedy_and_respects_partial_matching_and_dimensions() {
    let make = create_simple_persistence_diagram;
    let a = make(vec![(0, Some(100)), (0, Some(104))]);
    let mut b = make(vec![(0, Some(110)), (1, Some(103))]);
    // Greedy chooses (104, 103), leaving (100, 110). The optimal pairs
    // cost 1 + 3 + 6 under L1, and 1 + 9 + 36 before the L2 root.
    assert_eq!(wasserstein_distance(&a, &b, 1).unwrap().millionths, 10);
    assert_eq!(wasserstein_distance(&a, &b, 2).unwrap().millionths, 6);
    b.bars.reverse();
    assert_eq!(wasserstein_distance(&b, &a, 1).unwrap().millionths, 10);

    let small = make(vec![(100, Some(103))]);
    let far = make(vec![(200, Some(204))]);
    assert_eq!(wasserstein_distance(&small, &far, 2).unwrap().millionths, 5);
    let mut higher = small.clone();
    higher.bars[0].dimension = 7;
    assert_eq!(
        wasserstein_distance(&small, &higher, 1).unwrap().millionths,
        6
    );
    let malformed = make(vec![(200, Some(199))]);
    assert!(matches!(
        wasserstein_distance(&malformed, &malformed, 2),
        Err(PersistenceError::InvalidGraph(_))
    ));
}

#[test]
fn distance_matches_distinct_features_after_the_old_ten_bar_cutoff() {
    let mut a = create_simple_persistence_diagram(vec![(0, Some(900_000)); 24]);
    let mut b = a.clone();
    b.bars[23].death = Some(FilterValue::from_millionths(500_000));
    for p in [1, 2, 4, 10, 255] {
        assert_eq!(wasserstein_distance(&a, &b, p).unwrap().millionths, 400_000);
        assert_eq!(wasserstein_distance(&b, &a, p).unwrap().millionths, 400_000);
    }
    a.bars[0].birth = FilterValue::from_millionths(u32::MAX - 2);
    a.bars[0].death = Some(FilterValue::MAX);
    assert_eq!(a.bars[0].midpoint().millionths, u32::MAX - 1);
    let high = create_simple_persistence_diagram(vec![(u32::MAX, None)]);
    let empty = create_simple_persistence_diagram(Vec::new());
    assert_eq!(
        wasserstein_distance(&high, &empty, 4).unwrap().millionths,
        1_000_000
    );
}

// Helper functions for Wasserstein distance tests

fn create_test_persistence_diagram_for_wasserstein() -> PersistenceDiagram {
    PersistenceDiagram {
        schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
        bars: vec![PersistenceBar {
            birth: FilterValue::from_millionths(100_000),
            death: Some(FilterValue::from_millionths(300_000)),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(1),
                nodes: vec![NodeId(1)],
            },
            feature_weight: InfluenceWeight::from_millionths(200_000),
        }],
        source_graph_hash: ContentHash::compute(b"wasserstein_test_graph"),
        content_hash: ContentHash::compute(b"wasserstein_test_diagram"),
        authenticity_hash: AuthenticityHash::compute_keyed(b"test_key", b"wasserstein_test"),
        computation_metadata: ComputationMetadata {
            algorithm: "test".to_string(),
            node_count: 1,
            edge_count: 0,
            computation_time_us: 100,
            feature_counts: {
                let mut counts = BTreeMap::new();
                counts.insert(0, 1);
                counts
            },
            filter_range: (
                FilterValue::from_millionths(100_000),
                FilterValue::from_millionths(300_000),
            ),
        },
    }
}

fn create_different_persistence_diagram_for_wasserstein() -> PersistenceDiagram {
    PersistenceDiagram {
        schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
        bars: vec![PersistenceBar {
            birth: FilterValue::from_millionths(150_000),
            death: Some(FilterValue::from_millionths(400_000)),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(2),
                nodes: vec![NodeId(2)],
            },
            feature_weight: InfluenceWeight::from_millionths(250_000),
        }],
        source_graph_hash: ContentHash::compute(b"different_wasserstein_graph"),
        content_hash: ContentHash::compute(b"different_wasserstein_diagram"),
        authenticity_hash: AuthenticityHash::compute_keyed(
            b"test_key",
            b"different_wasserstein_test",
        ),
        computation_metadata: ComputationMetadata {
            algorithm: "test".to_string(),
            node_count: 1,
            edge_count: 0,
            computation_time_us: 100,
            feature_counts: {
                let mut counts = BTreeMap::new();
                counts.insert(0, 1);
                counts
            },
            filter_range: (
                FilterValue::from_millionths(150_000),
                FilterValue::from_millionths(400_000),
            ),
        },
    }
}

fn create_simple_persistence_diagram(bars_data: Vec<(u32, Option<u32>)>) -> PersistenceDiagram {
    let bars = bars_data
        .iter()
        .copied()
        .enumerate()
        .map(|(i, (birth, death))| PersistenceBar {
            birth: FilterValue::from_millionths(birth),
            death: death.map(FilterValue::from_millionths),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(i as u64 + 1),
                nodes: vec![NodeId(i as u64 + 1)],
            },
            feature_weight: InfluenceWeight::from_millionths(
                death.map_or(1_000_000, |value| value.saturating_sub(birth)),
            ),
        })
        .collect();

    PersistenceDiagram {
        schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
        bars,
        source_graph_hash: ContentHash::compute(b"simple_graph"),
        content_hash: ContentHash::compute(b"simple_diagram"),
        authenticity_hash: AuthenticityHash::compute_keyed(b"test_key", b"simple_test"),
        computation_metadata: ComputationMetadata {
            algorithm: "test".to_string(),
            node_count: bars_data.len() as u32,
            edge_count: 0,
            computation_time_us: 100,
            feature_counts: {
                let mut counts = BTreeMap::new();
                counts.insert(0, bars_data.len() as u32);
                counts
            },
            filter_range: (
                FilterValue::from_millionths(100_000),
                FilterValue::from_millionths(500_000),
            ),
        },
    }
}
