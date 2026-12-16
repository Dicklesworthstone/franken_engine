//! Forensic query API for causation graph analysis.
//!
//! This module provides a high-level API for querying causation graphs to understand
//! how decisions were made. It enables forensic analysis by extracting causal subgraphs,
//! explaining decision factors, and performing counterfactual analysis.
//!
//! ## Core Functionality
//!
//! - **Decision Explanation**: Given a decision ID, extract the complete causal chain
//! - **Subgraph Extraction**: Extract minimal causal subgraphs that explain outcomes
//! - **Counterfactual Analysis**: What-if scenarios and alternative outcome modeling
//! - **Forensic Reports**: Structured output for `frankenctl forensic explain` commands
//!
//! ## Query Types
//!
//! - **Causal Explanation**: "Why did decision X happen?"
//! - **Influence Analysis**: "What evidence most influenced this decision?"
//! - **Counterfactual**: "What would have happened if evidence Y was different?"
//! - **Timeline Reconstruction**: "What was the sequence of events leading to X?"
//!
//! Reference: [FF.3] Query API: 'why did X happen?' -> structural causal subgraph

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::causation_graph_schema::{
    CausationEdge, CausationGraph, CausationNode, CausationType, DecisionOutcome, EdgeId,
    GraphError, InfluenceWeight, NodeId, NodeType,
};
use crate::hash_tiers::{AuthenticityHash, ContentHash};
use crate::minimal_causal_set_inference::DecisionFactor;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Schema version for forensic query API.
pub const FORENSIC_QUERY_SCHEMA_VERSION: &str = "franken-engine.forensic-query.v1";
/// Component name for evidence linkage.
pub const FORENSIC_QUERY_COMPONENT: &str = "forensic_query_api";
/// Policy ID binding for this module.
pub const FORENSIC_QUERY_POLICY_ID: &str = "FF-3";

// ---------------------------------------------------------------------------
// Query Types
// ---------------------------------------------------------------------------

/// A forensic query for analyzing causation graphs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForensicQuery {
    /// Unique identifier for this query.
    pub query_id: String,
    /// Type of forensic analysis to perform.
    pub query_type: QueryType,
    /// Target of the query (decision ID, evidence ID, etc.).
    pub target: QueryTarget,
    /// Optional parameters for the query.
    pub parameters: QueryParameters,
    /// Unix timestamp when query was created.
    pub timestamp_ns: u64,
}

/// Types of forensic queries supported by the API.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "config")]
pub enum QueryType {
    /// Explain why a decision was made.
    CausalExplanation {
        /// Maximum depth to traverse in the causal chain.
        max_depth: usize,
        /// Whether to include weak influences below threshold.
        include_weak_influences: bool,
    },
    /// Analyze influence factors for a decision.
    InfluenceAnalysis {
        /// Minimum influence weight to include.
        min_influence_threshold: InfluenceWeight,
        /// Whether to rank influences by strength.
        rank_by_strength: bool,
    },
    /// Perform counterfactual analysis.
    CounterfactualAnalysis {
        /// Evidence atoms to modify in the counterfactual.
        modified_evidence: Vec<EvidenceModification>,
        /// Whether to recompute all downstream effects.
        recompute_downstream: bool,
    },
    /// Reconstruct timeline of events.
    TimelineReconstruction {
        /// Start timestamp for timeline window.
        start_timestamp_ns: u64,
        /// End timestamp for timeline window.
        end_timestamp_ns: u64,
        /// Whether to sort by causation order vs timestamp.
        sort_by_causation: bool,
    },
}

/// Target of a forensic query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "id")]
pub enum QueryTarget {
    /// Query about a specific decision.
    Decision(String),
    /// Query about a specific evidence atom.
    Evidence(String),
    /// Query about a specific node in the causation graph.
    Node(NodeId),
    /// Query about the entire graph.
    Graph,
}

/// Parameters for customizing forensic queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryParameters {
    /// Maximum number of results to return.
    pub limit: Option<usize>,
    /// Include detailed trace information.
    pub include_trace: bool,
    /// Include raw node/edge data.
    pub include_raw_data: bool,
    /// Filter by causation types.
    pub causation_type_filter: Option<Vec<CausationType>>,
    /// Filter by decision factors.
    pub decision_factor_filter: Option<Vec<DecisionFactor>>,
}

/// Modification to evidence for counterfactual analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceModification {
    /// ID of evidence atom to modify.
    pub evidence_id: String,
    /// New influence weight.
    pub new_influence: InfluenceWeight,
    /// New confidence level.
    pub new_confidence_millionths: Option<u32>,
    /// Description of the modification.
    pub description: String,
}

// ---------------------------------------------------------------------------
// Query Results
// ---------------------------------------------------------------------------

/// Result of a forensic query operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ForensicQueryResult {
    /// Query that produced this result.
    pub query: ForensicQuery,
    /// Status of the query execution.
    pub status: QueryStatus,
    /// Primary result data.
    pub result: QueryResult,
    /// Execution metadata.
    pub metadata: QueryMetadata,
}

/// Status of query execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QueryStatus {
    /// Query executed successfully.
    Success,
    /// Query failed with an error.
    Failed,
    /// Query was partially successful.
    PartialSuccess,
    /// Query execution timed out.
    Timeout,
}

/// Main result data from a forensic query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
#[allow(clippy::large_enum_variant)]
pub enum QueryResult {
    /// Causal explanation result.
    CausalExplanation(CausalExplanationResult),
    /// Influence analysis result.
    InfluenceAnalysis(InfluenceAnalysisResult),
    /// Counterfactual analysis result.
    CounterfactualAnalysis(CounterfactualAnalysisResult),
    /// Timeline reconstruction result.
    TimelineReconstruction(TimelineReconstructionResult),
    /// Error result.
    Error(String),
}

/// Result of causal explanation query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalExplanationResult {
    /// The target decision being explained.
    pub decision_node: CausationNode,
    /// Complete causal subgraph explaining the decision.
    pub causal_subgraph: CausalSubgraph,
    /// Summary of key causal factors.
    pub causal_summary: CausalSummary,
    /// Alternative paths that could have led to different outcomes.
    pub alternative_paths: Vec<AlternativePath>,
}

/// Result of influence analysis query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InfluenceAnalysisResult {
    /// Evidence atoms ranked by influence strength.
    pub ranked_influences: Vec<InfluenceFactor>,
    /// Distribution of influence across decision factors.
    pub factor_distribution: BTreeMap<DecisionFactor, InfluenceWeight>,
    /// Influence network showing relationships.
    pub influence_network: InfluenceNetwork,
}

/// Result of counterfactual analysis query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CounterfactualAnalysisResult {
    /// Original decision outcome.
    pub original_outcome: DecisionOutcome,
    /// Predicted outcome under counterfactual conditions.
    pub counterfactual_outcome: DecisionOutcome,
    /// Probability that outcome would change.
    pub outcome_change_probability: InfluenceWeight,
    /// Modified causal graph under counterfactual conditions.
    pub modified_subgraph: CausalSubgraph,
    /// Sensitivity analysis of the counterfactual.
    pub sensitivity_analysis: SensitivityAnalysis,
}

/// Result of timeline reconstruction query.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineReconstructionResult {
    /// Events in chronological order.
    pub timeline_events: Vec<TimelineEvent>,
    /// Critical decision points in the timeline.
    pub critical_points: Vec<CriticalPoint>,
    /// Parallel causation chains that occurred simultaneously.
    pub parallel_chains: Vec<ParallelChain>,
}

// ---------------------------------------------------------------------------
// Supporting Types
// ---------------------------------------------------------------------------

/// A subgraph extracted from the main causation graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSubgraph {
    /// Nodes in the subgraph.
    pub nodes: BTreeMap<NodeId, CausationNode>,
    /// Edges in the subgraph.
    pub edges: BTreeMap<EdgeId, CausationEdge>,
    /// Root nodes (nodes with no incoming edges in subgraph).
    pub root_nodes: Vec<NodeId>,
    /// Leaf nodes (nodes with no outgoing edges in subgraph).
    pub leaf_nodes: Vec<NodeId>,
    /// Total influence weight of the subgraph.
    pub total_influence: InfluenceWeight,
}

/// Summary of causal factors explaining a decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalSummary {
    /// Primary evidence atoms that influenced the decision.
    pub primary_evidence: Vec<NodeId>,
    /// Decision factors that were activated.
    pub activated_factors: Vec<DecisionFactor>,
    /// Total number of evidence atoms considered.
    pub evidence_count: u32,
    /// Aggregate confidence in the decision.
    pub aggregate_confidence_millionths: u32,
    /// Strongest single influence.
    pub strongest_influence: InfluenceWeight,
    /// Human-readable explanation.
    pub explanation: String,
}

/// Alternative path that could lead to a different outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlternativePath {
    /// Description of the alternative scenario.
    pub scenario: String,
    /// Evidence modifications required for this path.
    pub required_modifications: Vec<EvidenceModification>,
    /// Predicted alternative outcome.
    pub alternative_outcome: DecisionOutcome,
    /// Probability of this alternative path.
    pub probability: InfluenceWeight,
}

/// Individual influence factor in an analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfluenceFactor {
    /// Node that provided the influence.
    pub node_id: NodeId,
    /// Evidence atom ID if applicable.
    pub evidence_id: Option<String>,
    /// Strength of influence.
    pub influence_weight: InfluenceWeight,
    /// Type of influence.
    pub influence_type: InfluenceType,
    /// Description of how this factor influenced the decision.
    pub description: String,
}

/// Network of influence relationships.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InfluenceNetwork {
    /// Adjacency matrix of influence relationships.
    pub adjacency: BTreeMap<NodeId, Vec<(NodeId, InfluenceWeight)>>,
    /// Centrality scores for nodes in the network.
    pub centrality_scores: BTreeMap<NodeId, f64>,
    /// Communities of closely related influences.
    pub influence_communities: Vec<Vec<NodeId>>,
}

/// Type of influence exerted by evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InfluenceType {
    /// Direct evidence supporting the decision.
    DirectSupport,
    /// Evidence contradicting the decision.
    Contradiction,
    /// Contextual evidence that modifies interpretation.
    Contextual,
    /// Aggregated influence from multiple sources.
    Aggregate,
    /// Historical precedent influence.
    Precedent,
}

/// Sensitivity analysis for counterfactual scenarios.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SensitivityAnalysis {
    /// How sensitive the outcome is to each evidence modification.
    pub sensitivity_scores: BTreeMap<String, f64>,
    /// Evidence atoms with highest sensitivity.
    pub critical_evidence: Vec<String>,
    /// Robustness score of the original decision.
    pub robustness_score: f64,
}

/// Event in a reconstructed timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    /// Timestamp of the event.
    pub timestamp_ns: u64,
    /// Node associated with this event.
    pub node_id: NodeId,
    /// Type of event.
    pub event_type: EventType,
    /// Description of what happened.
    pub description: String,
}

/// Critical decision point in a timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticalPoint {
    /// Timestamp of the critical point.
    pub timestamp_ns: u64,
    /// Decision node at this point.
    pub decision_node: NodeId,
    /// Why this point was critical.
    pub criticality_reason: String,
    /// Impact score of this decision.
    pub impact_score: f64,
}

/// Parallel causation chain in timeline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParallelChain {
    /// Nodes in this parallel chain.
    pub chain_nodes: Vec<NodeId>,
    /// Start timestamp of the chain.
    pub start_timestamp_ns: u64,
    /// End timestamp of the chain.
    pub end_timestamp_ns: u64,
    /// Description of this parallel causation.
    pub description: String,
}

/// Type of timeline event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    /// Evidence was introduced.
    EvidenceIntroduced,
    /// Decision was made.
    DecisionMade,
    /// Influence was aggregated.
    InfluenceAggregated,
    /// Timeline branch point.
    BranchPoint,
}

/// Metadata about query execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryMetadata {
    /// Time taken to execute the query (microseconds).
    pub execution_time_us: u64,
    /// Number of nodes examined.
    pub nodes_examined: u32,
    /// Number of edges traversed.
    pub edges_traversed: u32,
    /// Size of the result subgraph.
    pub subgraph_size: u32,
    /// Any warnings generated during execution.
    pub warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// Query Engine
// ---------------------------------------------------------------------------

/// Main forensic query engine for causation graph analysis.
#[derive(Debug)]
pub struct ForensicQueryEngine {
    /// The causation graph being queried.
    graph: CausationGraph,
    /// Most recent request per ID. The complete request is in the result.
    result_cache: BTreeMap<String, ForensicQueryResult>,
    /// Configuration for the query engine.
    config: QueryEngineConfig,
}

/// Configuration for the forensic query engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryEngineConfig {
    /// Maximum execution time per query (microseconds).
    pub max_execution_time_us: u64,
    /// Maximum subgraph size to extract.
    pub max_subgraph_size: u32,
    /// Whether to enable result caching.
    pub enable_caching: bool,
    /// Default influence threshold for filtering.
    pub default_influence_threshold: InfluenceWeight,
}

impl Default for QueryEngineConfig {
    fn default() -> Self {
        Self {
            max_execution_time_us: 10_000_000, // 10 seconds
            max_subgraph_size: 1000,
            enable_caching: true,
            default_influence_threshold: InfluenceWeight::from_millionths(100_000), // 0.1
        }
    }
}

impl ForensicQueryEngine {
    /// Create a new forensic query engine.
    pub fn new(graph: CausationGraph) -> Self {
        Self {
            graph,
            result_cache: BTreeMap::new(),
            config: QueryEngineConfig::default(),
        }
    }

    /// Create a forensic query engine with custom configuration.
    pub fn with_config(graph: CausationGraph, config: QueryEngineConfig) -> Self {
        Self {
            graph,
            result_cache: BTreeMap::new(),
            config,
        }
    }

    /// Effective query limits and influence policy for this graph.
    pub fn config(&self) -> &QueryEngineConfig {
        &self.config
    }

    /// Execute a forensic query against the causation graph.
    pub fn execute_query(
        &mut self,
        query: ForensicQuery,
    ) -> Result<ForensicQueryResult, QueryError> {
        let start_time = std::time::Instant::now();

        // Check cache if enabled
        // IDs may be reused with a new limit, filter or timestamp. Compare
        // the complete typed query without serializing and hashing it twice.
        if self.config.enable_caching
            && let Some(previous) = self.result_cache.get(&query.query_id)
            && previous.query == query
        {
            return Ok(previous.clone());
        }

        let response = self.execute_timed(&query, start_time, true)?;
        if self.config.enable_caching {
            self.result_cache.insert(query.query_id, response.clone());
        }
        Ok(response)
    }

    /// An investigation consumes the typed error directly. Its timestamped
    /// one-shot queries never need a second copy of the graph in the cache.
    pub(crate) fn execute_for_investigation(
        &self,
        query: &ForensicQuery,
    ) -> Result<ForensicQueryResult, QueryError> {
        self.execute_timed(query, std::time::Instant::now(), false)
    }

    fn execute_timed(
        &self,
        query: &ForensicQuery,
        start_time: std::time::Instant,
        embed_failure: bool,
    ) -> Result<ForensicQueryResult, QueryError> {
        let result = match &query.query_type {
            QueryType::CausalExplanation {
                max_depth,
                include_weak_influences,
            } => self.execute_causal_explanation(query, *max_depth, *include_weak_influences),
            QueryType::InfluenceAnalysis {
                min_influence_threshold,
                rank_by_strength,
            } => {
                self.execute_influence_analysis(query, *min_influence_threshold, *rank_by_strength)
            }
            QueryType::CounterfactualAnalysis {
                modified_evidence,
                recompute_downstream,
            } => self.execute_counterfactual_analysis(
                query,
                modified_evidence,
                *recompute_downstream,
            ),
            QueryType::TimelineReconstruction {
                start_timestamp_ns,
                end_timestamp_ns,
                sort_by_causation,
            } => self.execute_timeline_reconstruction(
                query,
                *start_timestamp_ns,
                *end_timestamp_ns,
                *sort_by_causation,
            ),
        };

        let execution_time_us = start_time.elapsed().as_micros() as u64;

        // Check execution time limit
        if execution_time_us > self.config.max_execution_time_us {
            return Err(QueryError::ExecutionTimeout(execution_time_us));
        }

        let final_result = match result {
            Ok(mut query_result) => {
                query_result.metadata.execution_time_us = execution_time_us;
                query_result
            }
            Err(e) if !embed_failure => return Err(e),
            Err(e) => ForensicQueryResult {
                query: query.clone(),
                status: QueryStatus::Failed,
                result: QueryResult::Error(e.to_string()),
                metadata: QueryMetadata {
                    execution_time_us,
                    nodes_examined: 0,
                    edges_traversed: 0,
                    subgraph_size: 0,
                    warnings: vec![],
                },
            },
        };

        Ok(final_result)
    }

    /// Find the decision node for a given decision ID.
    pub fn find_decision_node(&self, decision_id: &str) -> Result<NodeId, QueryError> {
        for (node_id, node) in &self.graph.nodes {
            if let NodeType::Decision {
                decision_id: node_decision_id,
                ..
            } = &node.node_type
                && node_decision_id == decision_id
            {
                return Ok(*node_id);
            }
        }
        Err(QueryError::DecisionNotFound(decision_id.to_string()))
    }

    /// Extract a causal subgraph for a given target node.
    pub fn extract_causal_subgraph(
        &self,
        target_node: NodeId,
        max_depth: usize,
    ) -> Result<CausalSubgraph, QueryError> {
        self.extract_influences(target_node, max_depth, InfluenceWeight::ZERO, None)
    }

    fn check_subgraph_size(&self, len: usize) -> Result<(), QueryError> {
        if len > self.config.max_subgraph_size as usize {
            return Err(QueryError::SubgraphTooLarge(
                u32::try_from(len).unwrap_or(u32::MAX),
            ));
        }
        Ok(())
    }

    fn extract_influences(
        &self,
        target_node: NodeId,
        max_depth: usize,
        threshold: InfluenceWeight,
        filters: Option<&QueryParameters>,
    ) -> Result<CausalSubgraph, QueryError> {
        if !self.graph.nodes.contains_key(&target_node) {
            return Err(QueryError::NodeNotFound(target_node));
        }
        let mut visited_nodes = BTreeSet::new();
        let mut visited_edges = BTreeSet::new();
        let mut queue = VecDeque::new();

        queue.push_back((target_node, 0));
        visited_nodes.insert(target_node);

        while let Some((node_id, depth)) = queue.pop_front() {
            if depth >= max_depth {
                continue;
            }

            // Add all incoming edges and their source nodes
            if let Some(incoming_edges) = self.graph.reverse_adjacency.get(&node_id) {
                for edge_id in incoming_edges {
                    if let Some(edge) = self.graph.edges.get(edge_id)
                        && edge.weight >= threshold
                    {
                        if let Some(allowed) =
                            filters.and_then(|p| p.causation_type_filter.as_ref())
                            && !allowed.contains(&edge.causation_type)
                        {
                            continue;
                        }
                        // Aggregates have no factor. Traverse them to reach
                        // the evidence and decisions the filter applies to.
                        if let Some(allowed) =
                            filters.and_then(|p| p.decision_factor_filter.as_ref())
                            && let Some(factor) = self
                                .graph
                                .nodes
                                .get(&edge.source)
                                .and_then(Self::node_decision_factor)
                            && !allowed.contains(&factor)
                        {
                            continue;
                        }
                        visited_edges.insert(*edge_id);

                        if visited_nodes.insert(edge.source) {
                            queue.push_back((edge.source, depth + 1));
                        }
                    }
                }
            }
        }

        // Count before cloning any evidence or metadata. Keep the actual
        // size in refusals, including for a wide, shallow traversal.
        self.check_subgraph_size(visited_nodes.len())?;
        let mut nodes = BTreeMap::new();
        let mut edges = BTreeMap::new();
        let mut total_influence = InfluenceWeight::ZERO;

        for node_id in &visited_nodes {
            let node = self
                .graph
                .nodes
                .get(node_id)
                .ok_or(QueryError::NodeNotFound(*node_id))?;
            nodes.insert(*node_id, node.clone());
        }

        // Classify endpoints only from selected edges. An excluded parent
        // at the depth or strength boundary cannot disqualify a root.
        let mut roots = visited_nodes.clone();
        let mut leaves = visited_nodes;
        for edge_id in &visited_edges {
            if let Some(edge) = self.graph.edges.get(edge_id) {
                roots.remove(&edge.target);
                leaves.remove(&edge.source);
                edges.insert(*edge_id, edge.clone());
                total_influence.millionths = total_influence
                    .millionths
                    .saturating_add(edge.weight.millionths);
            }
        }

        Ok(CausalSubgraph {
            nodes,
            edges,
            root_nodes: roots.into_iter().collect(),
            leaf_nodes: leaves.into_iter().collect(),
            total_influence,
        })
    }

    fn max_graph_depth(&self) -> usize {
        self.graph.nodes.len().max(1)
    }

    fn resolve_query_node(&self, target: &QueryTarget) -> Result<NodeId, QueryError> {
        match target {
            QueryTarget::Decision(decision_id) => self.find_decision_node(decision_id),
            QueryTarget::Node(node_id) => {
                if self.graph.nodes.contains_key(node_id) {
                    Ok(*node_id)
                } else {
                    Err(QueryError::NodeNotFound(*node_id))
                }
            }
            QueryTarget::Evidence(evidence_id) => self
                .graph
                .nodes
                .iter()
                .find_map(|(node_id, node)| match &node.node_type {
                    NodeType::EvidenceAtom { dependency, .. }
                        if dependency.evidence_atom_id == *evidence_id =>
                    {
                        Some(*node_id)
                    }
                    _ => None,
                })
                .ok_or_else(|| {
                    QueryError::InvalidTarget(format!("Evidence not found: {evidence_id}"))
                }),
            QueryTarget::Graph => Err(QueryError::InvalidTarget(
                "query requires a concrete decision, evidence, or node target".to_string(),
            )),
        }
    }

    fn full_graph_subgraph(&self) -> CausalSubgraph {
        let mut total_influence = InfluenceWeight::ZERO;
        for edge in self.graph.edges.values() {
            total_influence.millionths = total_influence
                .millionths
                .saturating_add(edge.weight.millionths);
        }

        let root_nodes = self
            .graph
            .nodes
            .keys()
            .filter(|node_id| {
                self.graph
                    .reverse_adjacency
                    .get(node_id)
                    .is_none_or(Vec::is_empty)
            })
            .copied()
            .collect();
        let leaf_nodes = self
            .graph
            .nodes
            .keys()
            .filter(|node_id| self.graph.adjacency.get(node_id).is_none_or(Vec::is_empty))
            .copied()
            .collect();

        CausalSubgraph {
            nodes: self.graph.nodes.clone(),
            edges: self.graph.edges.clone(),
            root_nodes,
            leaf_nodes,
            total_influence,
        }
    }

    fn subgraph_for_query_target(
        &self,
        target: &QueryTarget,
    ) -> Result<CausalSubgraph, QueryError> {
        if matches!(target, QueryTarget::Graph) {
            self.check_subgraph_size(self.graph.nodes.len())?;
            Ok(self.full_graph_subgraph())
        } else {
            let target_node = self.resolve_query_node(target)?;
            self.extract_causal_subgraph(target_node, self.max_graph_depth())
        }
    }

    fn node_decision_factor(node: &CausationNode) -> Option<DecisionFactor> {
        match &node.node_type {
            NodeType::EvidenceAtom { dependency, .. } => Some(dependency.influenced_factor),
            NodeType::Decision { factor, .. } => Some(*factor),
            NodeType::AggregateInfluence { .. } => None,
        }
    }

    fn node_evidence_id(node: &CausationNode) -> Option<String> {
        match &node.node_type {
            NodeType::EvidenceAtom { dependency, .. } => Some(dependency.evidence_atom_id.clone()),
            _ => None,
        }
    }

    fn influence_type_for(edge: &CausationEdge) -> InfluenceType {
        match edge.causation_type {
            CausationType::Direct | CausationType::Evidential => InfluenceType::DirectSupport,
            CausationType::Indirect | CausationType::Logical | CausationType::Temporal => {
                InfluenceType::Contextual
            }
            CausationType::Correlational => InfluenceType::Precedent,
        }
    }

    /// Execute causal explanation query.
    fn execute_causal_explanation(
        &self,
        query: &ForensicQuery,
        max_depth: usize,
        include_weak_influences: bool,
    ) -> Result<ForensicQueryResult, QueryError> {
        let target_node_id = match &query.target {
            QueryTarget::Decision(decision_id) => self.find_decision_node(decision_id)?,
            QueryTarget::Node(node_id) => *node_id,
            _ => {
                return Err(QueryError::InvalidTarget(
                    "Causal explanation requires decision or node target".to_string(),
                ));
            }
        };

        let decision_node = self
            .graph
            .nodes
            .get(&target_node_id)
            .ok_or(QueryError::NodeNotFound(target_node_id))?
            .clone();

        // Extract causal subgraph
        let threshold = if include_weak_influences {
            InfluenceWeight::ZERO
        } else {
            self.config.default_influence_threshold
        };
        let causal_subgraph = self.extract_influences(
            target_node_id,
            max_depth,
            threshold,
            Some(&query.parameters),
        )?;

        // Generate causal summary
        let causal_summary = self.generate_causal_summary(&causal_subgraph, &decision_node)?;

        // Generate alternative paths
        let alternative_paths =
            self.generate_alternative_paths(&causal_subgraph, &decision_node)?;

        let result = CausalExplanationResult {
            decision_node,
            causal_subgraph,
            causal_summary,
            alternative_paths,
        };

        // Calculate metadata before moving result
        let nodes_examined = result.causal_subgraph.nodes.len() as u32;
        let edges_traversed = result.causal_subgraph.edges.len() as u32;

        Ok(ForensicQueryResult {
            query: query.clone(),
            status: QueryStatus::Success,
            result: QueryResult::CausalExplanation(result),
            metadata: QueryMetadata {
                execution_time_us: 0, // Will be filled by caller
                nodes_examined,
                edges_traversed,
                subgraph_size: nodes_examined,
                warnings: vec![],
            },
        })
    }

    /// Execute influence analysis query.
    fn execute_influence_analysis(
        &self,
        query: &ForensicQuery,
        min_threshold: InfluenceWeight,
        rank_by_strength: bool,
    ) -> Result<ForensicQueryResult, QueryError> {
        let subgraph = self.subgraph_for_query_target(&query.target)?;
        let causation_filter = query.parameters.causation_type_filter.as_ref();
        let factor_filter = query.parameters.decision_factor_filter.as_ref();

        let mut ranked_influences = Vec::new();
        let mut factor_distribution: BTreeMap<DecisionFactor, InfluenceWeight> = BTreeMap::new();
        let mut adjacency: BTreeMap<NodeId, Vec<(NodeId, InfluenceWeight)>> = BTreeMap::new();
        let mut centrality_totals: BTreeMap<NodeId, u64> = BTreeMap::new();
        let mut warnings = Vec::new();

        for edge in subgraph.edges.values() {
            if edge.weight.millionths < min_threshold.millionths {
                continue;
            }
            if let Some(allowed_types) = causation_filter
                && !allowed_types.contains(&edge.causation_type)
            {
                continue;
            }

            let Some(source_node) = subgraph.nodes.get(&edge.source) else {
                continue;
            };
            let factor = Self::node_decision_factor(source_node);
            if let Some(allowed_factors) = factor_filter {
                let Some(factor) = factor else {
                    continue;
                };
                if !allowed_factors.contains(&factor) {
                    continue;
                }
            }

            if let Some(factor) = factor {
                let entry = factor_distribution
                    .entry(factor)
                    .or_insert(InfluenceWeight::ZERO);
                entry.millionths = entry.millionths.saturating_add(edge.weight.millionths);
            }

            adjacency
                .entry(edge.source)
                .or_default()
                .push((edge.target, edge.weight));
            *centrality_totals.entry(edge.source).or_default() += u64::from(edge.weight.millionths);
            *centrality_totals.entry(edge.target).or_default() += u64::from(edge.weight.millionths);

            ranked_influences.push(InfluenceFactor {
                node_id: edge.source,
                evidence_id: Self::node_evidence_id(source_node),
                influence_weight: edge.weight,
                influence_type: Self::influence_type_for(edge),
                description: format!(
                    "{} influenced {} via {:?} with weight {}",
                    edge.source, edge.target, edge.causation_type, edge.weight
                ),
            });
        }

        if rank_by_strength {
            ranked_influences.sort_by(|left, right| {
                right
                    .influence_weight
                    .millionths
                    .cmp(&left.influence_weight.millionths)
                    .then_with(|| left.node_id.cmp(&right.node_id))
            });
        } else {
            ranked_influences.sort_by_key(|factor| factor.node_id);
        }

        if let Some(limit) = query.parameters.limit {
            ranked_influences.truncate(limit);
        }

        if ranked_influences.is_empty() {
            warnings.push("no causal influences matched the requested filters".to_string());
        }

        let max_centrality = centrality_totals.values().copied().max().unwrap_or(1) as f64;
        let centrality_scores = centrality_totals
            .into_iter()
            .map(|(node_id, total)| (node_id, total as f64 / max_centrality))
            .collect();
        let influence_communities = adjacency
            .iter()
            .map(|(source, targets)| {
                let mut community = Vec::with_capacity(targets.len() + 1);
                community.push(*source);
                community.extend(targets.iter().map(|(target, _)| *target));
                community
            })
            .collect();

        let influence_network = InfluenceNetwork {
            adjacency,
            centrality_scores,
            influence_communities,
        };

        let result = InfluenceAnalysisResult {
            ranked_influences,
            factor_distribution,
            influence_network,
        };

        Ok(ForensicQueryResult {
            query: query.clone(),
            status: QueryStatus::Success,
            result: QueryResult::InfluenceAnalysis(result),
            metadata: QueryMetadata {
                execution_time_us: 0,
                nodes_examined: subgraph.nodes.len() as u32,
                edges_traversed: subgraph.edges.len() as u32,
                subgraph_size: subgraph.nodes.len() as u32,
                warnings,
            },
        })
    }

    /// Execute counterfactual analysis query.
    fn execute_counterfactual_analysis(
        &self,
        query: &ForensicQuery,
        modified_evidence: &[EvidenceModification],
        recompute_downstream: bool,
    ) -> Result<ForensicQueryResult, QueryError> {
        let target_node_id = self.resolve_query_node(&query.target)?;
        let decision_node = self
            .graph
            .nodes
            .get(&target_node_id)
            .ok_or(QueryError::NodeNotFound(target_node_id))?;
        let original_outcome = match &decision_node.node_type {
            NodeType::Decision { outcome, .. } => *outcome,
            _ => {
                return Err(QueryError::InvalidTarget(
                    "Counterfactual analysis requires a decision target".to_string(),
                ));
            }
        };

        let mut modified_subgraph =
            self.extract_causal_subgraph(target_node_id, self.max_graph_depth())?;
        let original_total = modified_subgraph.total_influence.millionths.max(1) as f64;
        let mut sensitivity_scores = BTreeMap::new();
        let mut critical_evidence = Vec::new();

        for modification in modified_evidence {
            let mut matched_nodes = Vec::new();
            let mut max_delta = 0.0f64;

            for (node_id, node) in &mut modified_subgraph.nodes {
                let NodeType::EvidenceAtom {
                    dependency,
                    confidence_millionths,
                    ..
                } = &mut node.node_type
                else {
                    continue;
                };

                if dependency.evidence_atom_id != modification.evidence_id {
                    continue;
                }

                let original_influence = dependency
                    .influence_magnitude_millionths
                    .unsigned_abs()
                    .min(u64::from(InfluenceWeight::MAX.millionths))
                    as u32;
                let delta = original_influence.abs_diff(modification.new_influence.millionths);
                max_delta = max_delta.max(delta as f64 / original_total);

                dependency.influence_magnitude_millionths =
                    i64::from(modification.new_influence.millionths);
                if let Some(new_confidence) = modification.new_confidence_millionths {
                    *confidence_millionths = new_confidence.min(InfluenceWeight::MAX.millionths);
                }

                let material = format!(
                    "{}:{}:{}:{:?}",
                    modification.evidence_id,
                    modification.new_influence.millionths,
                    modification
                        .new_confidence_millionths
                        .unwrap_or(*confidence_millionths),
                    query.query_id
                );
                node.content_hash = ContentHash::compute(material.as_bytes());
                node.authenticity_hash = AuthenticityHash::compute_keyed(
                    FORENSIC_QUERY_POLICY_ID.as_bytes(),
                    material.as_bytes(),
                );
                matched_nodes.push(*node_id);
            }

            if matched_nodes.is_empty() {
                return Err(QueryError::InvalidTarget(format!(
                    "Counterfactual evidence not found in causal subgraph: {}",
                    modification.evidence_id
                )));
            }

            if recompute_downstream {
                for edge in modified_subgraph.edges.values_mut() {
                    if matched_nodes.contains(&edge.source) {
                        edge.weight = modification.new_influence;
                        let material = format!(
                            "{}:{}:{}:{}",
                            modification.evidence_id,
                            edge.source,
                            edge.target,
                            modification.new_influence.millionths
                        );
                        edge.content_hash = ContentHash::compute(material.as_bytes());
                    }
                }
            }

            let sensitivity = max_delta.min(1.0);
            sensitivity_scores.insert(modification.evidence_id.clone(), sensitivity);
            if sensitivity >= 0.1 {
                critical_evidence.push(modification.evidence_id.clone());
            }
        }

        modified_subgraph.total_influence = InfluenceWeight::from_millionths(
            modified_subgraph
                .edges
                .values()
                .fold(0u32, |sum, edge| sum.saturating_add(edge.weight.millionths)),
        );

        let max_sensitivity = sensitivity_scores
            .values()
            .copied()
            .fold(0.0f64, f64::max)
            .min(1.0);
        let robustness_score = 1.0 - max_sensitivity;
        let mut warnings = vec![
            "counterfactual query reports structural sensitivity only; no policy re-evaluator is available, so predicted outcome is held at the original outcome"
                .to_string(),
        ];
        if !recompute_downstream {
            warnings.push("downstream edge weights were not recomputed by request".to_string());
        }

        let result = CounterfactualAnalysisResult {
            original_outcome,
            counterfactual_outcome: original_outcome,
            outcome_change_probability: InfluenceWeight::ZERO,
            modified_subgraph,
            sensitivity_analysis: SensitivityAnalysis {
                sensitivity_scores,
                critical_evidence,
                robustness_score,
            },
        };
        let nodes_examined = result.modified_subgraph.nodes.len() as u32;
        let edges_traversed = result.modified_subgraph.edges.len() as u32;

        Ok(ForensicQueryResult {
            query: query.clone(),
            status: QueryStatus::PartialSuccess,
            result: QueryResult::CounterfactualAnalysis(result),
            metadata: QueryMetadata {
                execution_time_us: 0,
                nodes_examined,
                edges_traversed,
                subgraph_size: nodes_examined,
                warnings,
            },
        })
    }

    /// Execute timeline reconstruction query.
    fn execute_timeline_reconstruction(
        &self,
        query: &ForensicQuery,
        start_timestamp: u64,
        end_timestamp: u64,
        sort_by_causation: bool,
    ) -> Result<ForensicQueryResult, QueryError> {
        let subgraph = self.subgraph_for_query_target(&query.target)?;
        let order_index: BTreeMap<NodeId, usize> = self
            .graph
            .topological_order
            .iter()
            .enumerate()
            .map(|(index, node_id)| (*node_id, index))
            .collect();

        let mut timeline_events = Vec::new();
        for node in subgraph.nodes.values() {
            if node.timestamp_ns < start_timestamp || node.timestamp_ns > end_timestamp {
                continue;
            }

            let event_type = match &node.node_type {
                NodeType::EvidenceAtom { .. } => EventType::EvidenceIntroduced,
                NodeType::Decision { .. } => EventType::DecisionMade,
                NodeType::AggregateInfluence { .. } => EventType::InfluenceAggregated,
            };
            timeline_events.push(TimelineEvent {
                timestamp_ns: node.timestamp_ns,
                node_id: node.id,
                event_type,
                description: format!("{event_type:?} at {}", node.id),
            });
        }

        if sort_by_causation {
            timeline_events.sort_by_key(|event| {
                (
                    order_index
                        .get(&event.node_id)
                        .copied()
                        .unwrap_or(usize::MAX),
                    event.timestamp_ns,
                    event.node_id,
                )
            });
        } else {
            timeline_events.sort_by_key(|event| (event.timestamp_ns, event.node_id));
        }

        if let Some(limit) = query.parameters.limit {
            timeline_events.truncate(limit);
        }

        let event_node_ids: BTreeSet<_> =
            timeline_events.iter().map(|event| event.node_id).collect();
        let mut critical_points = Vec::new();
        for node_id in &event_node_ids {
            let Some(node) = subgraph.nodes.get(node_id) else {
                continue;
            };
            let NodeType::Decision { decision_id, .. } = &node.node_type else {
                continue;
            };
            let strongest_incoming = subgraph
                .edges
                .values()
                .filter(|edge| edge.target == *node_id)
                .map(|edge| edge.weight.to_f64())
                .fold(0.0f64, f64::max);
            critical_points.push(CriticalPoint {
                timestamp_ns: node.timestamp_ns,
                decision_node: *node_id,
                criticality_reason: format!("decision {decision_id} closed a causal chain"),
                impact_score: strongest_incoming,
            });
        }

        let mut timestamp_groups: BTreeMap<u64, Vec<NodeId>> = BTreeMap::new();
        for event in &timeline_events {
            timestamp_groups
                .entry(event.timestamp_ns)
                .or_default()
                .push(event.node_id);
        }
        let parallel_chains = timestamp_groups
            .into_iter()
            .filter_map(|(timestamp_ns, nodes)| {
                (nodes.len() > 1).then(|| ParallelChain {
                    chain_nodes: nodes,
                    start_timestamp_ns: timestamp_ns,
                    end_timestamp_ns: timestamp_ns,
                    description: "nodes share an identical event timestamp".to_string(),
                })
            })
            .collect();

        let result = TimelineReconstructionResult {
            timeline_events,
            critical_points,
            parallel_chains,
        };
        let nodes_examined = subgraph.nodes.len() as u32;
        let edges_traversed = subgraph.edges.len() as u32;

        Ok(ForensicQueryResult {
            query: query.clone(),
            status: QueryStatus::Success,
            result: QueryResult::TimelineReconstruction(result),
            metadata: QueryMetadata {
                execution_time_us: 0,
                nodes_examined,
                edges_traversed,
                subgraph_size: nodes_examined,
                warnings: vec![],
            },
        })
    }

    /// Generate causal summary for a subgraph.
    fn generate_causal_summary(
        &self,
        subgraph: &CausalSubgraph,
        _decision_node: &CausationNode,
    ) -> Result<CausalSummary, QueryError> {
        let mut primary_evidence = Vec::new();
        let mut activated_factors = Vec::new();
        let mut evidence_count = 0;
        let mut confidence_sum = 0u64;
        let mut strongest_influence = InfluenceWeight::ZERO;

        // Analyze nodes in subgraph
        for (node_id, node) in &subgraph.nodes {
            match &node.node_type {
                NodeType::EvidenceAtom {
                    confidence_millionths,
                    ..
                } => {
                    evidence_count += 1;
                    confidence_sum += u64::from(*confidence_millionths);
                    primary_evidence.push(*node_id);
                }
                NodeType::Decision { factor, .. } if !activated_factors.contains(factor) => {
                    activated_factors.push(*factor);
                }
                _ => {}
            }
        }

        // Find strongest influence
        for edge in subgraph.edges.values() {
            if edge.weight.millionths > strongest_influence.millionths {
                strongest_influence = edge.weight;
            }
        }

        let explanation = format!(
            "Decision influenced by {} evidence atoms through {} decision factors",
            evidence_count,
            activated_factors.len()
        );

        Ok(CausalSummary {
            primary_evidence,
            activated_factors,
            evidence_count,
            aggregate_confidence_millionths: if evidence_count == 0 {
                0
            } else {
                (confidence_sum / u64::from(evidence_count)) as u32
            },
            strongest_influence,
            explanation,
        })
    }

    /// Generate alternative paths for counterfactual analysis.
    fn generate_alternative_paths(
        &self,
        subgraph: &CausalSubgraph,
        decision_node: &CausationNode,
    ) -> Result<Vec<AlternativePath>, QueryError> {
        let (target_decision_id, original_outcome) = match &decision_node.node_type {
            NodeType::Decision {
                decision_id,
                outcome,
                ..
            } => (decision_id.as_str(), *outcome),
            _ => return Ok(Vec::new()),
        };

        let mut alternatives = Vec::new();
        for (node_id, node) in &subgraph.nodes {
            if *node_id == decision_node.id {
                continue;
            }

            let NodeType::Decision {
                decision_id,
                outcome,
                ..
            } = &node.node_type
            else {
                continue;
            };
            if *outcome == original_outcome {
                continue;
            }

            // The probability of an alternative path is the causal influence
            // the alternative decision EXERTS (strongest outgoing edge, e.g.
            // its link toward the target decision) — not the influence it
            // receives. Using incoming edges yielded probability 0 for any
            // alternative with no in-edges even when it directly influenced
            // the target (bd-ou0ne). Alternatives with no outgoing edges fall
            // back to their strongest incoming influence.
            let strongest_outgoing = subgraph
                .edges
                .values()
                .filter(|edge| edge.source == *node_id)
                .map(|edge| edge.weight)
                .max_by_key(|weight| weight.millionths);
            let probability = strongest_outgoing.unwrap_or_else(|| {
                subgraph
                    .edges
                    .values()
                    .filter(|edge| edge.target == *node_id)
                    .map(|edge| edge.weight)
                    .max_by_key(|weight| weight.millionths)
                    .unwrap_or(InfluenceWeight::ZERO)
            });

            alternatives.push(AlternativePath {
                scenario: format!(
                    "Observed causal-subgraph decision {decision_id} had outcome {outcome:?}, differing from target decision {target_decision_id}"
                ),
                required_modifications: Vec::new(),
                alternative_outcome: *outcome,
                probability,
            });
        }

        alternatives.sort_by(|left, right| {
            right
                .probability
                .millionths
                .cmp(&left.probability.millionths)
                .then_with(|| left.scenario.cmp(&right.scenario))
        });

        Ok(alternatives)
    }
}

// ---------------------------------------------------------------------------
// Error Types
// ---------------------------------------------------------------------------

/// Errors that can occur during forensic query execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryError {
    /// Decision with given ID not found.
    DecisionNotFound(String),
    /// Node with given ID not found.
    NodeNotFound(NodeId),
    /// Invalid query target for the query type.
    InvalidTarget(String),
    /// Query execution exceeded time limit.
    ExecutionTimeout(u64),
    /// Subgraph too large to extract.
    SubgraphTooLarge(u32),
    /// Graph operation error.
    GraphError(GraphError),
    /// Serialization error.
    SerializationError(String),
}

impl fmt::Display for QueryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            QueryError::DecisionNotFound(id) => write!(f, "Decision not found: {}", id),
            QueryError::NodeNotFound(id) => write!(f, "Node not found: {}", id),
            QueryError::InvalidTarget(msg) => write!(f, "Invalid target: {}", msg),
            QueryError::ExecutionTimeout(time) => write!(f, "Query execution timeout: {}μs", time),
            QueryError::SubgraphTooLarge(size) => write!(f, "Subgraph too large: {} nodes", size),
            QueryError::GraphError(e) => write!(f, "Graph error: {}", e),
            QueryError::SerializationError(e) => write!(f, "Serialization error: {}", e),
        }
    }
}

impl std::error::Error for QueryError {}

impl From<GraphError> for QueryError {
    fn from(error: GraphError) -> Self {
        QueryError::GraphError(error)
    }
}

impl From<serde_json::Error> for QueryError {
    fn from(error: serde_json::Error) -> Self {
        QueryError::SerializationError(error.to_string())
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::causation_graph_schema::{
        CausationEdge, CausationGraph, CausationNode, EdgeId, NodeId,
    };
    use crate::hash_tiers::{AuthenticityHash, ContentHash};
    use crate::minimal_causal_set_inference::{CausalDependency, DecisionFactor};

    fn create_test_graph() -> CausationGraph {
        let mut graph = CausationGraph::new();

        // Add evidence node
        let evidence_node = CausationNode {
            id: NodeId(1),
            node_type: NodeType::EvidenceAtom {
                dependency: CausalDependency {
                    evidence_atom_id: "test-evidence".to_string(),
                    evidence_type: "test_evidence".to_string(),
                    influenced_factor: DecisionFactor::PosteriorProbability,
                    influence_magnitude_millionths: 700_000,
                    evidence_content_hash: ContentHash::compute(b"evidence-data"),
                },
                evidence_hash: ContentHash::compute(b"evidence"),
                confidence_millionths: 900_000,
            },
            content_hash: ContentHash::compute(b"evidence-node"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"evidence", b"key"),
            timestamp_ns: 1000000,
            metadata: BTreeMap::new(),
        };

        // Add decision node
        let decision_node = CausationNode {
            id: NodeId(2),
            node_type: NodeType::Decision {
                decision_id: "test-decision".to_string(),
                factor: DecisionFactor::GuardrailActivation,
                context_hash: ContentHash::compute(b"decision-context"),
                outcome: DecisionOutcome::Deny,
            },
            content_hash: ContentHash::compute(b"decision-node"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"decision", b"key"),
            timestamp_ns: 2000000,
            metadata: BTreeMap::new(),
        };

        graph.add_node(evidence_node).unwrap();
        graph.add_node(decision_node).unwrap();

        // Add causal edge
        let edge = CausationEdge {
            id: EdgeId(1),
            source: NodeId(1),
            target: NodeId(2),
            weight: InfluenceWeight::from_millionths(800_000),
            causation_type: CausationType::Direct,
            content_hash: ContentHash::compute(b"test-edge"),
            timestamp_ns: 1500000,
            metadata: BTreeMap::new(),
        };

        graph.add_edge(edge).unwrap();
        graph
    }

    fn default_query_parameters(limit: Option<usize>) -> QueryParameters {
        QueryParameters {
            limit,
            include_trace: false,
            include_raw_data: false,
            causation_type_filter: None,
            decision_factor_filter: None,
        }
    }

    #[test]
    fn test_forensic_query_engine_creation() {
        let graph = create_test_graph();
        let engine = ForensicQueryEngine::new(graph);

        assert_eq!(engine.config.max_execution_time_us, 10_000_000);
        assert!(engine.config.enable_caching);
    }

    #[test]
    fn test_find_decision_node() {
        let graph = create_test_graph();
        let engine = ForensicQueryEngine::new(graph);

        let node_id = engine.find_decision_node("test-decision").unwrap();
        assert_eq!(node_id, NodeId(2));

        let not_found = engine.find_decision_node("nonexistent");
        assert!(matches!(not_found, Err(QueryError::DecisionNotFound(_))));
    }

    #[test]
    fn test_causal_subgraph_extraction() {
        let graph = create_test_graph();
        let engine = ForensicQueryEngine::new(graph);

        let subgraph = engine.extract_causal_subgraph(NodeId(2), 5).unwrap();

        assert_eq!(subgraph.nodes.len(), 2); // Both nodes should be included
        assert_eq!(subgraph.edges.len(), 1); // One edge connecting them
        assert!(subgraph.leaf_nodes.contains(&NodeId(2))); // Decision node is leaf
        assert!(subgraph.root_nodes.contains(&NodeId(1))); // Evidence node is root
    }

    #[test]
    fn test_causal_explanation_query() {
        let graph = create_test_graph();
        let mut engine = ForensicQueryEngine::new(graph);

        let query = ForensicQuery {
            query_id: "test-query-1".to_string(),
            query_type: QueryType::CausalExplanation {
                max_depth: 5,
                include_weak_influences: false,
            },
            target: QueryTarget::Decision("test-decision".to_string()),
            parameters: QueryParameters {
                limit: None,
                include_trace: false,
                include_raw_data: false,
                causation_type_filter: None,
                decision_factor_filter: None,
            },
            timestamp_ns: 3000000,
        };

        let result = engine.execute_query(query).unwrap();

        assert_eq!(result.status, QueryStatus::Success);
        assert!(matches!(result.result, QueryResult::CausalExplanation(_)));

        if let QueryResult::CausalExplanation(explanation) = result.result {
            assert_eq!(explanation.decision_node.id, NodeId(2));
            assert_eq!(explanation.causal_summary.evidence_count, 1);
            assert_eq!(
                explanation.causal_summary.aggregate_confidence_millionths,
                900_000
            );
        }
    }

    #[test]
    fn test_causal_explanation_reports_observed_alternative_decision_paths() {
        let mut graph = create_test_graph();
        let alternative_decision_node = CausationNode {
            id: NodeId(3),
            node_type: NodeType::Decision {
                decision_id: "observed-allow-path".to_string(),
                factor: DecisionFactor::GuardrailActivation,
                context_hash: ContentHash::compute(b"alternative-decision-context"),
                outcome: DecisionOutcome::Allow,
            },
            content_hash: ContentHash::compute(b"alternative-decision-node"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"alternative-decision", b"key"),
            timestamp_ns: 1_500_000,
            metadata: BTreeMap::new(),
        };
        graph.add_node(alternative_decision_node).unwrap();
        graph
            .add_edge(CausationEdge {
                id: EdgeId(2),
                source: NodeId(3),
                target: NodeId(2),
                weight: InfluenceWeight::from_millionths(250_000),
                causation_type: CausationType::Indirect,
                content_hash: ContentHash::compute(b"alternative-path-edge"),
                timestamp_ns: 1_750_000,
                metadata: BTreeMap::new(),
            })
            .unwrap();

        let mut engine = ForensicQueryEngine::new(graph);
        let query = ForensicQuery {
            query_id: "causal-alternative-paths".to_string(),
            query_type: QueryType::CausalExplanation {
                max_depth: 5,
                include_weak_influences: true,
            },
            target: QueryTarget::Decision("test-decision".to_string()),
            parameters: default_query_parameters(None),
            timestamp_ns: 3_000_000,
        };

        let result = engine.execute_query(query).unwrap();
        let QueryResult::CausalExplanation(explanation) = result.result else {
            panic!("expected causal explanation result");
        };
        assert_eq!(explanation.alternative_paths.len(), 1);
        assert_eq!(
            explanation.alternative_paths[0].alternative_outcome,
            DecisionOutcome::Allow
        );
        assert_eq!(
            explanation.alternative_paths[0].probability,
            InfluenceWeight::from_millionths(250_000)
        );
        assert!(
            explanation.alternative_paths[0]
                .required_modifications
                .is_empty()
        );
        assert!(
            explanation.alternative_paths[0]
                .scenario
                .contains("observed-allow-path")
        );
    }

    #[test]
    fn test_influence_analysis_uses_causal_edges() {
        let graph = create_test_graph();
        let mut engine = ForensicQueryEngine::new(graph);

        let query = ForensicQuery {
            query_id: "influence-uses-edges".to_string(),
            query_type: QueryType::InfluenceAnalysis {
                min_influence_threshold: InfluenceWeight::from_millionths(100_000),
                rank_by_strength: true,
            },
            target: QueryTarget::Decision("test-decision".to_string()),
            parameters: default_query_parameters(None),
            timestamp_ns: 3_000_000,
        };

        let result = engine.execute_query(query).unwrap();
        assert_eq!(result.status, QueryStatus::Success);
        assert_eq!(result.metadata.nodes_examined, 2);
        assert_eq!(result.metadata.edges_traversed, 1);

        let QueryResult::InfluenceAnalysis(analysis) = result.result else {
            panic!("expected influence analysis result");
        };
        assert_eq!(analysis.ranked_influences.len(), 1);
        assert_eq!(analysis.ranked_influences[0].node_id, NodeId(1));
        assert_eq!(
            analysis.ranked_influences[0].evidence_id.as_deref(),
            Some("test-evidence")
        );
        assert_eq!(
            analysis.ranked_influences[0].influence_weight,
            InfluenceWeight::from_millionths(800_000)
        );
        assert_eq!(
            analysis
                .factor_distribution
                .get(&DecisionFactor::PosteriorProbability)
                .copied(),
            Some(InfluenceWeight::from_millionths(800_000))
        );
        assert_eq!(
            analysis
                .influence_network
                .adjacency
                .get(&NodeId(1))
                .unwrap()[0],
            (NodeId(2), InfluenceWeight::from_millionths(800_000))
        );
    }

    #[test]
    fn test_counterfactual_analysis_reports_structural_sensitivity() {
        let graph = create_test_graph();
        let mut engine = ForensicQueryEngine::new(graph);

        let query = ForensicQuery {
            query_id: "counterfactual-structural".to_string(),
            query_type: QueryType::CounterfactualAnalysis {
                modified_evidence: vec![EvidenceModification {
                    evidence_id: "test-evidence".to_string(),
                    new_influence: InfluenceWeight::from_millionths(100_000),
                    new_confidence_millionths: Some(500_000),
                    description: "lower confidence for structural sensitivity".to_string(),
                }],
                recompute_downstream: true,
            },
            target: QueryTarget::Decision("test-decision".to_string()),
            parameters: default_query_parameters(None),
            timestamp_ns: 3_000_001,
        };

        let result = engine.execute_query(query).unwrap();
        assert_eq!(result.status, QueryStatus::PartialSuccess);
        assert!(
            result
                .metadata
                .warnings
                .iter()
                .any(|warning| warning.contains("structural sensitivity only"))
        );

        let QueryResult::CounterfactualAnalysis(analysis) = &result.result else {
            panic!("expected counterfactual analysis result");
        };
        assert_eq!(analysis.original_outcome, DecisionOutcome::Deny);
        assert_eq!(analysis.counterfactual_outcome, DecisionOutcome::Deny);
        assert_eq!(analysis.outcome_change_probability, InfluenceWeight::ZERO);
        let sensitivity = analysis
            .sensitivity_analysis
            .sensitivity_scores
            .get("test-evidence")
            .copied()
            .expect("test evidence sensitivity should be present");
        assert!((sensitivity - 0.75).abs() < 1e-9);
        assert_eq!(
            analysis.sensitivity_analysis.critical_evidence,
            vec!["test-evidence".to_string()]
        );
        assert_eq!(
            analysis
                .modified_subgraph
                .edges
                .get(&EdgeId(1))
                .unwrap()
                .weight,
            InfluenceWeight::from_millionths(100_000)
        );
    }

    #[test]
    fn test_timeline_reconstruction_emits_graph_events() {
        let graph = create_test_graph();
        let mut engine = ForensicQueryEngine::new(graph);

        let query = ForensicQuery {
            query_id: "timeline-from-graph".to_string(),
            query_type: QueryType::TimelineReconstruction {
                start_timestamp_ns: 0,
                end_timestamp_ns: 3_000_000,
                sort_by_causation: true,
            },
            target: QueryTarget::Graph,
            parameters: default_query_parameters(None),
            timestamp_ns: 3_000_002,
        };

        let result = engine.execute_query(query).unwrap();
        assert_eq!(result.status, QueryStatus::Success);
        assert_eq!(result.metadata.nodes_examined, 2);
        assert_eq!(result.metadata.edges_traversed, 1);

        let QueryResult::TimelineReconstruction(timeline) = result.result else {
            panic!("expected timeline reconstruction result");
        };
        assert_eq!(timeline.timeline_events.len(), 2);
        assert_eq!(timeline.timeline_events[0].node_id, NodeId(1));
        assert_eq!(timeline.timeline_events[1].node_id, NodeId(2));
        assert_eq!(timeline.critical_points.len(), 1);
        assert_eq!(timeline.critical_points[0].decision_node, NodeId(2));
        assert!((timeline.critical_points[0].impact_score - 0.8).abs() < 1e-9);
    }

    #[test]
    fn test_influence_weight_operations() {
        let w1 = InfluenceWeight::from_millionths(500_000);
        let w2 = InfluenceWeight::from_f64(0.75);

        assert!(w2.millionths > w1.millionths);
        assert!((w2.to_f64() - 0.75).abs() < 1e-6);
    }

    #[test]
    fn test_query_serialization() {
        let query = ForensicQuery {
            query_id: "serialization-test".to_string(),
            query_type: QueryType::CausalExplanation {
                max_depth: 3,
                include_weak_influences: true,
            },
            target: QueryTarget::Decision("test-decision".to_string()),
            parameters: QueryParameters {
                limit: Some(10),
                include_trace: true,
                include_raw_data: false,
                causation_type_filter: Some(vec![CausationType::Direct]),
                decision_factor_filter: None,
            },
            timestamp_ns: 1234567890,
        };

        let serialized = serde_json::to_string(&query).unwrap();
        let deserialized: ForensicQuery = serde_json::from_str(&serialized).unwrap();

        assert_eq!(query, deserialized);
    }

    #[test]
    fn test_query_engine_config() {
        let config = QueryEngineConfig {
            max_execution_time_us: 5_000_000,
            max_subgraph_size: 500,
            enable_caching: false,
            default_influence_threshold: InfluenceWeight::from_millionths(200_000),
        };

        let graph = create_test_graph();
        let engine = ForensicQueryEngine::with_config(graph, config.clone());

        assert_eq!(engine.config.max_execution_time_us, 5_000_000);
        assert!(!engine.config.enable_caching);
    }
}
