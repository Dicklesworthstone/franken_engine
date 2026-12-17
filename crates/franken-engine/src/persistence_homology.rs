//! Persistence diagram extraction from causation DAG.
//!
//! This module implements persistent homology analysis on causation graphs,
//! extracting topological features that persist across multiple decision incidents.
//! Each causation DAG produces a persistence diagram with bars corresponding to
//! causally-significant decision structures.
//!
//! ## Algorithm Overview
//!
//! Uses a ripser-style algorithm to compute persistence diagrams:
//! 1. Build filtered simplicial complex from the causation DAG
//! 2. Compute persistent homology using reduction algorithm
//! 3. Extract birth-death pairs for each homological feature
//! 4. Generate deterministic persistence diagram
//!
//! ## Key Properties
//!
//! - **Deterministic**: Same DAG → byte-identical diagram
//! - **Canonical**: Uses length-prefixed canonical encoding
//! - **Content-hashed**: All diagrams are cryptographically signed
//! - **Dimension-aware**: Tracks 0-dimensional and 1-dimensional features
//!
//! Reference: [NN.1] Persistence diagram extraction from causation DAG

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::ops::{Add, AddAssign, Sub, SubAssign};

use num_bigint::BigUint;
use serde::{Deserialize, Serialize};

use crate::causation_graph_schema::{CausationGraph, EdgeId, InfluenceWeight, NodeId};
use crate::hash_tiers::{AuthenticityHash, ContentHash};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Schema version for persistence diagrams.
pub const PERSISTENCE_DIAGRAM_SCHEMA_VERSION: &str = "franken-engine.persistence-diagram.v1";
/// Component name for persistence analysis.
pub const PERSISTENCE_COMPONENT: &str = "persistence_homology";
/// Policy ID for this module.
pub const PERSISTENCE_POLICY_ID: &str = "NN-1";

// ---------------------------------------------------------------------------
// Core Types
// ---------------------------------------------------------------------------

/// A persistence diagram extracted from a causation DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceDiagram {
    /// Schema version for compatibility.
    pub schema_version: String,
    /// Persistence bars representing topological features.
    pub bars: Vec<PersistenceBar>,
    /// Source causation graph hash.
    pub source_graph_hash: ContentHash,
    /// Content hash of this diagram for integrity verification.
    pub content_hash: ContentHash,
    /// Authenticity hash including signature verification.
    pub authenticity_hash: AuthenticityHash,
    /// Metadata about the computation.
    pub computation_metadata: ComputationMetadata,
}

/// A single persistence bar in the diagram.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PersistenceBar {
    /// Birth time when the feature appears.
    pub birth: FilterValue,
    /// Death time when the feature disappears (None for infinite persistence).
    pub death: Option<FilterValue>,
    /// Homological dimension (0 for components, 1 for cycles).
    pub dimension: u8,
    /// Representative element for this feature.
    pub representative: FeatureRepresentative,
    /// Influence weight associated with this feature.
    pub feature_weight: InfluenceWeight,
}

impl PersistenceBar {
    /// Compute the persistence (lifespan) of this bar.
    pub fn persistence(&self) -> Option<FilterValue> {
        self.death.map(|death| FilterValue {
            millionths: death.millionths.saturating_sub(self.birth.millionths),
        })
    }

    /// Check if this bar has infinite persistence.
    pub fn is_infinite(&self) -> bool {
        self.death.is_none()
    }

    /// Get the midpoint of this bar's lifespan.
    pub fn midpoint(&self) -> FilterValue {
        match self.death {
            Some(death) => FilterValue {
                millionths: self.birth.millionths.midpoint(death.millionths),
            },
            None => self.birth, // For infinite bars, use birth time
        }
    }
}

/// Filter value used in the persistence computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FilterValue {
    /// Value in millionths for deterministic representation.
    pub millionths: u32,
}

impl FilterValue {
    /// Create a new filter value from millionths.
    pub fn from_millionths(millionths: u32) -> Self {
        Self { millionths }
    }

    /// Create from floating point value.
    pub fn from_f64(value: f64) -> Self {
        let millionths = (value * 1_000_000.0).round() as u32;
        Self { millionths }
    }

    /// Convert to floating point value.
    pub fn to_f64(self) -> f64 {
        self.millionths as f64 / 1_000_000.0
    }

    /// Zero filter value.
    pub const ZERO: Self = Self { millionths: 0 };

    /// Maximum filter value.
    pub const MAX: Self = Self {
        millionths: u32::MAX,
    };
}

impl fmt::Display for FilterValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.6}", self.to_f64())
    }
}

/// Representative element for a topological feature.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "type", content = "data")]
pub enum FeatureRepresentative {
    /// 0-dimensional feature (connected component).
    Component {
        /// Root node of the component.
        root_node: NodeId,
        /// All nodes in the component.
        nodes: Vec<NodeId>,
    },
    /// 1-dimensional feature (cycle in the DAG).
    Cycle {
        /// Edges forming the cycle.
        edges: Vec<EdgeId>,
        /// Total weight of the cycle.
        cycle_weight: InfluenceWeight,
    },
}

/// Metadata about the persistence computation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputationMetadata {
    /// Algorithm used for computation.
    pub algorithm: String,
    /// Number of nodes in the source graph.
    pub node_count: u32,
    /// Number of edges in the source graph.
    pub edge_count: u32,
    /// Computation time in microseconds.
    pub computation_time_us: u64,
    /// Number of features found in each dimension.
    pub feature_counts: BTreeMap<u8, u32>,
    /// Filter range used in computation.
    pub filter_range: (FilterValue, FilterValue),
}

// ---------------------------------------------------------------------------
// Persistence Computation
// ---------------------------------------------------------------------------

/// Computes persistence diagrams from causation graphs.
pub struct PersistenceComputer {
    /// Configuration for the computation.
    config: PersistenceConfig,
}

/// Configuration for persistence computation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceConfig {
    /// Maximum dimension to compute.
    pub max_dimension: u8,
    /// Minimum persistence threshold.
    pub persistence_threshold: FilterValue,
    /// Filter function to use.
    pub filter_type: FilterType,
    /// Enable cycle detection.
    pub detect_cycles: bool,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            max_dimension: 1,
            persistence_threshold: FilterValue::from_millionths(10_000), // 0.01
            filter_type: FilterType::InfluenceWeight,
            detect_cycles: true,
        }
    }
}

/// Type of filtration to apply to the causation graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterType {
    /// Filter by influence weight (default).
    InfluenceWeight,
    /// Scale timestamps from the earliest to the latest observation.
    Temporal,
    /// Longest causal path from a root, reserving one final step for edges.
    GraphDistance,
    /// Equal parts inverse influence, elapsed time and graph distance.
    Combined,
}

impl PersistenceComputer {
    /// Create a new persistence computer with default configuration.
    pub fn new() -> Self {
        Self {
            config: PersistenceConfig::default(),
        }
    }

    /// Create a persistence computer with custom configuration.
    pub fn with_config(config: PersistenceConfig) -> Self {
        Self { config }
    }

    /// Configuration used for subsequent diagram computations.
    pub fn config(&self) -> &PersistenceConfig {
        &self.config
    }

    /// Compute persistence diagram from a causation graph.
    pub fn compute_diagram(
        &self,
        graph: &CausationGraph,
    ) -> Result<PersistenceDiagram, PersistenceError> {
        let start_time = std::time::Instant::now();

        // Build filtration from the causation graph
        let filtration = self.build_filtration(graph)?;

        // Compute persistence using reduction algorithm
        let bars = self.compute_persistence_bars(&filtration)?;

        // Filter bars by persistence threshold
        let filtered_bars = self.filter_bars(bars)?;

        let computation_time_us = start_time.elapsed().as_micros() as u64;

        // Build metadata
        let metadata = ComputationMetadata {
            algorithm: "ripser-style".to_string(),
            node_count: graph.nodes.len() as u32,
            edge_count: graph.edges.len() as u32,
            computation_time_us,
            feature_counts: self.count_features(&filtered_bars),
            filter_range: filtration.range(),
        };

        // Compute content hash
        let content_hash = self.compute_diagram_hash(&filtered_bars, &metadata)?;

        // Create persistence diagram
        let diagram = PersistenceDiagram {
            schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
            bars: filtered_bars,
            source_graph_hash: graph.metadata.graph_hash,
            content_hash,
            authenticity_hash: AuthenticityHash::compute_keyed(
                b"persistence_key",
                content_hash.as_bytes(),
            ),
            computation_metadata: metadata,
        };

        Ok(diagram)
    }

    /// Build filtration from causation graph.
    fn build_filtration(&self, graph: &CausationGraph) -> Result<Filtration, PersistenceError> {
        let kind = self.config.filter_type;
        let mut filtration = Filtration::new(kind);
        let mut depths = BTreeMap::<NodeId, u64>::new();
        let mut depth_span = 1;
        if matches!(kind, FilterType::GraphDistance | FilterType::Combined) {
            for id in &graph.topological_order {
                let mut depth = 0;
                for incoming in graph.reverse_adjacency.get(id).into_iter().flatten() {
                    let parent = graph
                        .edges
                        .get(incoming)
                        .filter(|edge| edge.target == *id)
                        .and_then(|edge| depths.get(&edge.source))
                        .ok_or_else(|| {
                            PersistenceError::InvalidGraph(
                                "invalid causal order or incoming edge".to_owned(),
                            )
                        })?;
                    depth = depth.max(parent + 1);
                }
                depth_span = depth_span.max(depth + 1);
                if !graph.nodes.contains_key(id) || depths.insert(*id, depth).is_some() {
                    return Err(PersistenceError::InvalidGraph(
                        "invalid causal order".to_owned(),
                    ));
                }
            }
            if depths.len() != graph.nodes.len() {
                return Err(PersistenceError::InvalidGraph(
                    "missing node in causal order".to_owned(),
                ));
            }
        }

        let (start, end) = if matches!(kind, FilterType::Temporal | FilterType::Combined) {
            graph
                .nodes
                .values()
                .map(|n| n.timestamp_ns)
                .chain(graph.edges.values().map(|e| e.timestamp_ns))
                .fold((u64::MAX, 0), |(lo, hi), t| (lo.min(t), hi.max(t)))
        } else {
            (0, 0)
        };
        let scaled = |value: u64, span: u64| {
            (u128::from(value) * 1_000_000 / u128::from(span.max(1))) as u32
        };
        let value = |time: u64, depth: u64, inverse: u32| {
            let temporal = || scaled(time - start, end - start);
            let level = || scaled(depth, depth_span);
            FilterValue::from_millionths(match kind {
                FilterType::InfluenceWeight => inverse,
                FilterType::Temporal => temporal(),
                FilterType::GraphDistance => level(),
                FilterType::Combined => (inverse + temporal() + level()) / 3,
            })
        };

        // A face must be present no later than its coface. Equal times are
        // safe because stable sorting retains node-before-edge order.
        let mut births = BTreeMap::new();
        for (id, node) in &graph.nodes {
            if node.id != *id {
                return Err(PersistenceError::InvalidGraph(
                    "inconsistent node id".to_owned(),
                ));
            }
            let depth = depths.get(id).copied().unwrap_or_default();
            let birth = value(node.timestamp_ns, depth, 0);
            filtration.add_node(*id, birth);
            births.insert(*id, (birth, depth));
        }
        for (id, edge) in &graph.edges {
            let endpoint = |node| {
                births.get(&node).copied().ok_or_else(|| {
                    PersistenceError::InvalidGraph(format!("missing endpoint {node:?}"))
                })
            };
            let (source, a) = endpoint(edge.source)?;
            let (target, b) = endpoint(edge.target)?;
            if *id != edge.id || (!depths.is_empty() && a >= b) {
                return Err(PersistenceError::InvalidGraph(
                    "inconsistent causal edge".to_owned(),
                ));
            }
            let inverse = InfluenceWeight::MAX
                .millionths
                .saturating_sub(edge.weight.millionths);
            let when = value(edge.timestamp_ns, a.max(b) + 1, inverse);
            filtration.add_edge(
                *id,
                edge.source,
                edge.target,
                when.max(source).max(target),
                edge.weight,
            );
        }
        filtration.sort();
        Ok(filtration)
    }

    /// Compute persistence bars using the reduction algorithm.
    fn compute_persistence_bars(
        &self,
        filtration: &Filtration,
    ) -> Result<Vec<PersistenceBar>, PersistenceError> {
        let mut bars = Vec::new();
        let mut union_find = UnionFind::new();
        // Union by rank can choose a different root than the oldest
        // component. Keep its live bar separately from the tree shape.
        let mut active = BTreeMap::new();
        let cycles = self.config.detect_cycles && self.config.max_dimension >= 1;
        let mut forest_weights = BTreeMap::new();
        // Adjacency of the spanning forest accumulated as components merge.
        // Each undirected entry records the `EdgeId` that linked two nodes, so
        // that when a later edge closes a cycle we can reconstruct the unique
        // tree path between its endpoints and emit a real representative cycle
        // (replacing the former `edges: vec![]` stub).
        let mut spanning_adj: BTreeMap<NodeId, Vec<(NodeId, EdgeId)>> = BTreeMap::new();

        // Process each simplex in the filtration
        for simplex in &filtration.simplices {
            match simplex {
                Simplex::Node { id, filter_value } => {
                    // Birth of a 0-dimensional feature (connected component)
                    union_find.make_set(*id);
                    active.insert(*id, bars.len());

                    let bar = PersistenceBar {
                        birth: *filter_value,
                        death: None, // Will be updated when component merges
                        dimension: 0,
                        representative: FeatureRepresentative::Component {
                            root_node: *id,
                            nodes: vec![*id],
                        },
                        feature_weight: InfluenceWeight::from_millionths(100_000), // Default weight
                    };
                    bars.push(bar);
                }
                Simplex::Edge {
                    id,
                    source,
                    target,
                    filter_value,
                    weight,
                } => {
                    let root_source = union_find.find(*source);
                    let root_target = union_find.find(*target);

                    if root_source != root_target {
                        let missing = || {
                            PersistenceError::InvalidGraph(
                                "edge encountered before its endpoint".to_owned(),
                            )
                        };
                        let a = active.remove(&root_source).ok_or_else(missing)?;
                        let b = active.remove(&root_target).ok_or_else(missing)?;
                        // The filtration is ordered by birth then node ID.
                        // The older bar survives regardless of edge direction.
                        let (older, younger) = bars.split_at_mut(a.max(b));
                        let survivor = &mut older[a.min(b)];
                        let ending = &mut younger[0];
                        ending.death = Some(*filter_value);
                        let keep = ending.persistence() >= Some(self.config.persistence_threshold);
                        if let (
                            FeatureRepresentative::Component { nodes, .. },
                            FeatureRepresentative::Component { nodes: merged, .. },
                        ) = (&mut survivor.representative, &mut ending.representative)
                        {
                            // Copy a component at death only if we actually
                            // return that snapshot. Otherwise reuse its storage.
                            let mut members = if keep {
                                merged.clone()
                            } else {
                                std::mem::take(merged)
                            };
                            if members.len() > nodes.len() {
                                std::mem::swap(nodes, &mut members);
                            }
                            nodes.append(&mut members);
                        }
                        union_find.union(root_source, root_target);
                        active.insert(union_find.find(root_source), a.min(b));
                        if !cycles {
                            continue;
                        }
                        forest_weights.insert(*id, weight.millionths);
                        // This edge is a spanning-forest edge; record it in both
                        // directions so cycle reconstruction can walk the tree.
                        spanning_adj
                            .entry(*source)
                            .or_default()
                            .push((*target, *id));
                        spanning_adj
                            .entry(*target)
                            .or_default()
                            .push((*source, *id));
                    } else if cycles {
                        // Cycle detected - birth of a 1-dimensional feature. The
                        // representative cycle is the unique spanning-tree path
                        // between the endpoints plus this closing edge.
                        let mut cycle_edges =
                            spanning_tree_path_edges(&spanning_adj, *source, *target);
                        let total_weight =
                            cycle_edges.iter().fold(weight.millionths, |sum, edge| {
                                sum.saturating_add(forest_weights[edge])
                            });
                        cycle_edges.push(*id);

                        let cycle_bar = PersistenceBar {
                            birth: *filter_value,
                            death: None, // Cycles persist indefinitely in DAGs
                            dimension: 1,
                            representative: FeatureRepresentative::Cycle {
                                edges: cycle_edges,
                                cycle_weight: InfluenceWeight::from_millionths(total_weight),
                            },
                            feature_weight: *weight,
                        };
                        bars.push(cycle_bar);
                    }
                }
            }
        }

        Ok(bars)
    }

    /// Filter bars by persistence threshold.
    fn filter_bars(
        &self,
        mut bars: Vec<PersistenceBar>,
    ) -> Result<Vec<PersistenceBar>, PersistenceError> {
        bars.retain(|bar| {
            match bar.persistence() {
                Some(persistence) => persistence >= self.config.persistence_threshold,
                None => true, // Keep infinite bars
            }
        });

        // Sort bars for deterministic output
        bars.sort_by(|a, b| {
            a.birth
                .cmp(&b.birth)
                .then_with(|| a.death.cmp(&b.death))
                .then_with(|| a.dimension.cmp(&b.dimension))
        });

        Ok(bars)
    }

    /// Count features by dimension.
    fn count_features(&self, bars: &[PersistenceBar]) -> BTreeMap<u8, u32> {
        let mut counts = BTreeMap::new();
        for bar in bars {
            *counts.entry(bar.dimension).or_insert(0) += 1;
        }
        counts
    }

    /// Compute content hash for the persistence diagram.
    fn compute_diagram_hash(
        &self,
        bars: &[PersistenceBar],
        metadata: &ComputationMetadata,
    ) -> Result<ContentHash, PersistenceError> {
        // Serialize the bars and metadata for hashing
        let mut hash_data = Vec::new();

        // Add schema version
        hash_data.extend_from_slice(PERSISTENCE_DIAGRAM_SCHEMA_VERSION.as_bytes());

        // Add bars in deterministic order
        for bar in bars {
            hash_data.extend_from_slice(&bar.birth.millionths.to_le_bytes());
            if let Some(death) = bar.death {
                hash_data.extend_from_slice(&[1u8]); // Has death
                hash_data.extend_from_slice(&death.millionths.to_le_bytes());
            } else {
                hash_data.extend_from_slice(&[0u8]); // Infinite
            }
            hash_data.extend_from_slice(&[bar.dimension]);
            hash_data.extend_from_slice(&bar.feature_weight.millionths.to_le_bytes());
        }

        // Add structural metadata. NOTE: only content-derived, deterministic
        // fields participate in the content hash. `computation_time_us` is
        // wall-clock telemetry that varies run-to-run and is deliberately
        // EXCLUDED — folding it in would make `content_hash` (and the derived
        // `authenticity_hash`) non-deterministic, violating the load-bearing
        // "same DAG -> byte-identical diagram" invariant that NN.2 Wasserstein
        // comparisons depend on.
        hash_data.extend_from_slice(&metadata.node_count.to_le_bytes());
        hash_data.extend_from_slice(&metadata.edge_count.to_le_bytes());

        Ok(ContentHash::compute(&hash_data))
    }
}

impl Default for PersistenceComputer {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Filtration Data Structure
// ---------------------------------------------------------------------------

/// Filtration of the causation graph for persistence computation.
#[derive(Debug, Clone)]
struct Filtration {
    /// Type of filter applied.
    _filter_type: FilterType,
    /// Ordered simplices in the filtration.
    simplices: Vec<Simplex>,
}

impl Filtration {
    /// Create a new empty filtration.
    fn new(filter_type: FilterType) -> Self {
        Self {
            _filter_type: filter_type,
            simplices: Vec::new(),
        }
    }

    /// Add a node to the filtration.
    fn add_node(&mut self, id: NodeId, filter_value: FilterValue) {
        self.simplices.push(Simplex::Node { id, filter_value });
    }

    /// Add an edge to the filtration.
    fn add_edge(
        &mut self,
        id: EdgeId,
        source: NodeId,
        target: NodeId,
        filter_value: FilterValue,
        weight: InfluenceWeight,
    ) {
        self.simplices.push(Simplex::Edge {
            id,
            source,
            target,
            filter_value,
            weight,
        });
    }

    /// Sort simplices by filter value.
    fn sort(&mut self) {
        self.simplices.sort_by_key(|a| a.filter_value());
    }

    /// Get the range of filter values.
    fn range(&self) -> (FilterValue, FilterValue) {
        if self.simplices.is_empty() {
            return (FilterValue::ZERO, FilterValue::ZERO);
        }

        let min = self
            .simplices
            .iter()
            .map(|s| s.filter_value())
            .min()
            .unwrap_or(FilterValue::ZERO);
        let max = self
            .simplices
            .iter()
            .map(|s| s.filter_value())
            .max()
            .unwrap_or(FilterValue::ZERO);
        (min, max)
    }
}

/// A simplex in the filtration (node or edge).
#[derive(Debug, Clone, Copy)]
enum Simplex {
    /// 0-dimensional simplex (node).
    Node {
        id: NodeId,
        filter_value: FilterValue,
    },
    /// 1-dimensional simplex (edge).
    Edge {
        id: EdgeId,
        source: NodeId,
        target: NodeId,
        filter_value: FilterValue,
        weight: InfluenceWeight,
    },
}

impl Simplex {
    /// Get the filter value for this simplex.
    fn filter_value(&self) -> FilterValue {
        match self {
            Simplex::Node { filter_value, .. } => *filter_value,
            Simplex::Edge { filter_value, .. } => *filter_value,
        }
    }
}

/// Reconstruct the `EdgeId`s on the unique path between `from` and `to` in the
/// spanning forest described by `adjacency`.
///
/// `adjacency` maps each node to `(neighbour, edge_id)` pairs for the edges that
/// were chosen as spanning-forest (component-merging) edges. Because a spanning
/// forest is acyclic, a breadth-first search yields the unique tree path; the
/// returned `EdgeId`s are ordered from `from` to `to`. Returns an empty vector
/// when `from == to` or when the two endpoints are not connected in the forest
/// (the latter cannot happen for a genuine cycle edge, whose endpoints are by
/// definition already in the same component).
fn spanning_tree_path_edges(
    adjacency: &BTreeMap<NodeId, Vec<(NodeId, EdgeId)>>,
    from: NodeId,
    to: NodeId,
) -> Vec<EdgeId> {
    if from == to {
        return Vec::new();
    }

    // BFS recording, for each discovered node, the (predecessor, edge) used to
    // reach it so the path can be reconstructed by walking back from `to`.
    let mut came_from: BTreeMap<NodeId, (NodeId, EdgeId)> = BTreeMap::new();
    let mut visited: BTreeSet<NodeId> = BTreeSet::new();
    let mut queue: VecDeque<NodeId> = VecDeque::new();
    visited.insert(from);
    queue.push_back(from);

    while let Some(node) = queue.pop_front() {
        if node == to {
            break;
        }
        if let Some(neighbours) = adjacency.get(&node) {
            for (next, edge_id) in neighbours {
                if visited.insert(*next) {
                    came_from.insert(*next, (node, *edge_id));
                    queue.push_back(*next);
                }
            }
        }
    }

    let mut edges = Vec::new();
    let mut cursor = to;
    while cursor != from {
        match came_from.get(&cursor) {
            Some((prev, edge_id)) => {
                edges.push(*edge_id);
                cursor = *prev;
            }
            // Endpoints unreachable in the forest: no representative path.
            None => return Vec::new(),
        }
    }
    edges.reverse();
    edges
}

// ---------------------------------------------------------------------------
// Union-Find Data Structure
// ---------------------------------------------------------------------------

/// Union-find data structure for connected components.
#[derive(Debug)]
struct UnionFind {
    /// Parent pointers.
    parent: BTreeMap<NodeId, NodeId>,
    /// Rank for union by rank.
    rank: BTreeMap<NodeId, u32>,
}

impl UnionFind {
    /// Create a new empty union-find structure.
    fn new() -> Self {
        Self {
            parent: BTreeMap::new(),
            rank: BTreeMap::new(),
        }
    }

    /// Make a new set containing only the given element.
    fn make_set(&mut self, x: NodeId) {
        self.parent.insert(x, x);
        self.rank.insert(x, 0);
    }

    /// Find the root of the set containing the given element.
    fn find(&mut self, x: NodeId) -> NodeId {
        let parent = self.parent.get(&x).copied().unwrap_or(x);
        if parent != x {
            let root = self.find(parent);
            self.parent.insert(x, root); // Path compression
            root
        } else {
            x
        }
    }

    /// Union two sets.
    fn union(&mut self, x: NodeId, y: NodeId) {
        let root_x = self.find(x);
        let root_y = self.find(y);

        if root_x == root_y {
            return;
        }

        let rank_x = self.rank.get(&root_x).copied().unwrap_or(0);
        let rank_y = self.rank.get(&root_y).copied().unwrap_or(0);

        // Union by rank
        if rank_x < rank_y {
            self.parent.insert(root_x, root_y);
        } else if rank_x > rank_y {
            self.parent.insert(root_y, root_x);
        } else {
            self.parent.insert(root_y, root_x);
            self.rank.insert(root_x, rank_x + 1);
        }
    }
}

// ---------------------------------------------------------------------------
// Error Types
// ---------------------------------------------------------------------------

/// Errors that can occur during persistence computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersistenceError {
    /// Invalid graph structure.
    InvalidGraph(String),
    /// Computation failed.
    ComputationFailed(String),
    /// Configuration error.
    InvalidConfig(String),
    /// Memory allocation failed.
    OutOfMemory,
    /// Timeout during computation.
    Timeout,
}

impl fmt::Display for PersistenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PersistenceError::InvalidGraph(msg) => write!(f, "Invalid graph: {}", msg),
            PersistenceError::ComputationFailed(msg) => write!(f, "Computation failed: {}", msg),
            PersistenceError::InvalidConfig(msg) => write!(f, "Invalid configuration: {}", msg),
            PersistenceError::OutOfMemory => write!(f, "Out of memory"),
            PersistenceError::Timeout => write!(f, "Computation timeout"),
        }
    }
}

impl std::error::Error for PersistenceError {}

// ---------------------------------------------------------------------------
// Wasserstein Distance
// ---------------------------------------------------------------------------

/// Compute the p-th order Wasserstein distance between two persistence diagrams.
///
/// The Wasserstein distance measures the minimal cost of transforming one diagram
/// into another via optimal matching of persistence bars. This is a key metric
/// for comparing topological similarity between different causation graphs.
///
/// # Parameters
///
/// - `diagram1`, `diagram2`: The persistence diagrams to compare
/// - `p`: The order of the Wasserstein distance (typically 2 for L2-Wasserstein)
///
/// # Returns
///
/// The p-th order Wasserstein distance in millionths, rounded down once at
/// the end and capped at u32::MAX. An unmatched feature costs its lifetime.
/// Infinite bars use the existing one-unit lifetime convention.
///
/// # Examples
///
/// ```rust,ignore
/// let distance = wasserstein_distance(&diagram1, &diagram2, 2)?;
/// if distance == WassersteinDistance::ZERO {
///     println!("Diagrams are identical");
/// }
/// ```
pub fn wasserstein_distance(
    diagram1: &PersistenceDiagram,
    diagram2: &PersistenceDiagram,
    p: u8,
) -> Result<WassersteinDistance, PersistenceError> {
    WassersteinReference::new(diagram1, p)?.distance_to(diagram2)
}

/// Validate and prepare the reference just once when searching many incidents.
pub(crate) struct WassersteinReference {
    groups: BTreeMap<u8, Vec<WassersteinPoint>>,
    order: u8,
}

impl WassersteinReference {
    pub(crate) fn new(diagram: &PersistenceDiagram, order: u8) -> Result<Self, PersistenceError> {
        if order == 0 {
            return Err(PersistenceError::InvalidConfig(
                "Wasserstein order p must be >= 1".to_string(),
            ));
        }
        let groups = extract_bars_by_dimension(&diagram.bars)
            .into_iter()
            .map(|(dim, bars)| Ok((dim, bars_to_points(&bars)?)))
            .collect::<Result<_, PersistenceError>>()?;
        Ok(Self { groups, order })
    }

    pub(crate) fn distance_to(
        &self,
        diagram: &PersistenceDiagram,
    ) -> Result<WassersteinDistance, PersistenceError> {
        // Include every represented dimension and round only once.
        let mut total = BigUint::default();
        let mut right = extract_bars_by_dimension(&diagram.bars);
        for (dim, a) in &self.groups {
            let b = right.remove(dim).unwrap_or_default();
            total += dimension_cost(a, &bars_to_points(&b)?, self.order);
        }
        for b in right.values() {
            total += dimension_cost(&[], &bars_to_points(b)?, self.order);
        }
        Ok(distance_from_power(total, self.order))
    }
}

fn extract_bars_by_dimension(bars: &[PersistenceBar]) -> BTreeMap<u8, Vec<&PersistenceBar>> {
    let mut groups = BTreeMap::<u8, Vec<_>>::new();
    for bar in bars {
        groups.entry(bar.dimension).or_default().push(bar);
    }
    groups
}

fn bars_to_points(bars: &[&PersistenceBar]) -> Result<Vec<WassersteinPoint>, PersistenceError> {
    let mut points = Vec::new();
    points
        .try_reserve_exact(bars.len())
        .map_err(|_| PersistenceError::OutOfMemory)?;
    for bar in bars {
        let birth = u64::from(bar.birth.millionths);
        let death = bar
            .death
            .map_or(birth + 1_000_000, |d| u64::from(d.millionths));
        if death < birth {
            return Err(PersistenceError::InvalidGraph(
                "persistence feature dies before its birth".to_owned(),
            ));
        }
        points.push(WassersteinPoint { birth, death });
    }
    points.sort_unstable();
    Ok(points)
}

fn distance_from_power(cost: BigUint, p: u8) -> WassersteinDistance {
    let root = if p == 1 {
        cost
    } else {
        cost.nth_root(u32::from(p))
    };
    WassersteinDistance::from_millionths(u32::try_from(root).unwrap_or(u32::MAX))
}

/// Coordinates include the one-unit projection for infinite features. Even
/// squared coordinates summed over an addressable slice of bars fit u128.
/// Higher orders use the engine's existing arbitrary-precision arithmetic.
fn dimension_cost(a: &[WassersteinPoint], b: &[WassersteinPoint], p: u8) -> BigUint {
    if a == b {
        return BigUint::default();
    }
    let (a, b) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    match p {
        1 => powered_assignment(a, b, u128::from).into(),
        2 => powered_assignment(a, b, |d| u128::from(d).pow(2)).into(),
        _ => powered_assignment(a, b, |d| BigUint::from(d).pow(u32::from(p))),
    }
}

/// Minimize the p-powered Lp transport cost with a full lifetime charged
/// for each unmatched feature. Sorted rows are the smaller side.
fn powered_assignment<T>(
    rows: &[WassersteinPoint],
    cols: &[WassersteinPoint],
    power: impl Fn(u64) -> T,
) -> T
where
    T: Default + Clone + Ord + Add<Output = T> + Sub<Output = T> + AddAssign + SubAssign,
{
    let mut total = T::default();
    let Some(first) = rows.first() else {
        for point in cols {
            total += power(point.death - point.birth);
        }
        return total;
    };
    // Default influence filtrations have a common birth for every H0 bar.
    // Convex one-dimensional costs are minimized in sorted order. Padding
    // the shorter sorted lifetime list with zeroes gives the exact unmatched
    // cost, with no quadratic table or general assignment search.
    if rows
        .iter()
        .chain(cols)
        .all(|point| point.birth == first.birth)
    {
        let missing = cols.len() - rows.len();
        for point in &cols[..missing] {
            total += power(point.death - point.birth);
        }
        for (a, b) in rows.iter().zip(&cols[missing..]) {
            total += power(a.death.abs_diff(b.death));
        }
        return total;
    }

    // Equal-size sets of infinite cycles are also one-dimensional when
    // neither endpoint can be cheaper to leave unmatched. Here the two
    // coordinate deltas coincide and every pair beats two deletions.
    let span = first.death - first.birth;
    if rows.len() == cols.len()
        && rows.iter().chain(cols).all(|x| x.death - x.birth == span)
        && rows.last().unwrap().birth.max(cols.last().unwrap().birth)
            - first.birth.min(cols[0].birth)
            <= span
    {
        for (a, b) in rows.iter().zip(cols) {
            let cost = power(a.birth.abs_diff(b.birth));
            total += cost.clone() + cost;
        }
        return total;
    }

    let lifetime = |x: &WassersteinPoint| power(x.death - x.birth);
    let left: Vec<_> = rows.iter().map(lifetime).collect();
    let right: Vec<_> = cols.iter().map(lifetime).collect();
    let max_right = right.iter().max().expect("nonempty columns").clone();
    for penalty in &right {
        total += penalty.clone();
    }
    // Start by charging every column as unmatched. Match each row to a
    // distinct column, refunding its initial charge. Either transport both
    // points or leave both unmatched. Adding the same max_right per row
    // makes every edge cost nonnegative, so potentials can remain unsigned.
    total += minimum_assignment(rows.len(), cols.len(), |i, j| {
        let transport = power(rows[i].birth.abs_diff(cols[j].birth))
            + power(rows[i].death.abs_diff(cols[j].death));
        transport.min(left[i].clone() + right[j].clone()) + (max_right.clone() - right[j].clone())
    });
    for _ in rows {
        total -= max_right.clone();
    }
    total
}

/// Maximum number of distinct pairs within both coordinate tolerances.
/// Infinite features can only match other infinite features of the same
/// dimension. A single candidate cannot explain several reference bars.
pub(crate) fn shared_feature_count(
    left: &PersistenceDiagram,
    right: &PersistenceDiagram,
    tolerance: u32,
) -> u32 {
    let group = |diagram: &PersistenceDiagram| {
        let mut groups = BTreeMap::<_, Vec<_>>::new();
        for bar in &diagram.bars {
            groups
                .entry((bar.dimension, bar.is_infinite()))
                .or_default()
                .push((bar.birth.millionths, bar.death.map_or(0, |d| d.millionths)));
        }
        groups
    };
    let mut right = group(right);
    let mut count = 0;
    for (key, mut a) in group(left) {
        let Some(mut b) = right.remove(&key) else {
            continue;
        };
        if a.len() > b.len() {
            std::mem::swap(&mut a, &mut b);
        }
        // All infinite cycles and common-birth components reduce to a
        // sorted interval search. Pair the earliest feasible coordinates.
        if key.1 || a.iter().chain(&b).all(|x| x.0 == a[0].0) {
            let coordinate = |x: &(u32, u32)| if key.1 { x.0 } else { x.1 };
            a.sort_unstable_by_key(coordinate);
            b.sort_unstable_by_key(coordinate);
            let mut j = 0;
            for x in a {
                let value = coordinate(&x);
                while j < b.len() && coordinate(&b[j]) < value.saturating_sub(tolerance) {
                    j += 1;
                }
                if j < b.len() && value.abs_diff(coordinate(&b[j])) <= tolerance {
                    count += 1;
                    j += 1;
                }
            }
        } else {
            // A zero-cost pair is a valid match. Minimizing the number
            // of disallowed pairs maximizes the cardinality of the rest.
            count += a.len()
                - minimum_assignment(a.len(), b.len(), |i, j| {
                    usize::from(
                        a[i].0.abs_diff(b[j].0) > tolerance || a[i].1.abs_diff(b[j].1) > tolerance,
                    )
                });
        }
    }
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// Rectangular Hungarian assignment in O(rows² × columns) time and linear
/// space. Column zero is the unmatched root of each augmenting path. The
/// stored column potentials are negated so all reduced costs stay unsigned.
fn minimum_assignment<T>(rows: usize, cols: usize, cost: impl Fn(usize, usize) -> T) -> T
where
    T: Default + Clone + Ord + Add<Output = T> + Sub<Output = T> + AddAssign + SubAssign,
{
    debug_assert!(rows <= cols);
    let mut row_price = vec![T::default(); rows + 1];
    let mut column_credit = vec![T::default(); cols + 1];
    let mut owner = vec![0; cols + 1];
    let mut previous = vec![0; cols + 1];
    let mut reached = vec![false; cols + 1];
    let mut slack = vec![None::<T>; cols + 1];
    for row in 1..=rows {
        owner[0] = row;
        reached.fill(false);
        slack.fill(None);
        let mut j = 0;
        loop {
            reached[j] = true;
            let i = owner[j];
            let mut next = 0;
            for k in 1..=cols {
                if reached[k] {
                    continue;
                }
                let candidate =
                    cost(i - 1, k - 1) + column_credit[k].clone() - row_price[i].clone();
                if slack[k].as_ref().is_none_or(|old| &candidate < old) {
                    slack[k] = Some(candidate);
                    previous[k] = j;
                }
                if next == 0 || slack[k] < slack[next] {
                    next = k;
                }
            }
            let delta = slack[next].as_ref().expect("a free column remains").clone();
            for k in 0..=cols {
                if reached[k] {
                    row_price[owner[k]] += delta.clone();
                    column_credit[k] += delta.clone();
                } else if let Some(value) = &mut slack[k] {
                    *value -= delta.clone();
                }
            }
            j = next;
            if owner[j] == 0 {
                break;
            }
        }
        while j != 0 {
            let from = previous[j];
            owner[j] = owner[from];
            j = from;
        }
    }
    column_credit.swap_remove(0)
}

// ---------------------------------------------------------------------------
// Wasserstein Distance Types
// ---------------------------------------------------------------------------

/// Wasserstein distance value between persistence diagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct WassersteinDistance {
    /// Distance in millionths for deterministic representation.
    pub millionths: u32,
}

impl WassersteinDistance {
    /// Create a new Wasserstein distance from millionths.
    pub fn from_millionths(millionths: u32) -> Self {
        Self { millionths }
    }

    /// Create from floating point value.
    pub fn from_f64(value: f64) -> Self {
        let millionths = (value * 1_000_000.0).round() as u32;
        Self { millionths }
    }

    /// Convert to floating point value.
    pub fn to_f64(self) -> f64 {
        self.millionths as f64 / 1_000_000.0
    }

    /// Zero distance (identical diagrams).
    pub const ZERO: Self = Self { millionths: 0 };

    /// Maximum representable distance.
    pub const MAX: Self = Self {
        millionths: u32::MAX,
    };
}

impl fmt::Display for WassersteinDistance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:.6}", self.to_f64())
    }
}

/// Point in persistence diagram space for Wasserstein distance computation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct WassersteinPoint {
    /// Birth time.
    birth: u64,
    /// Death time.
    death: u64,
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::causation_graph_schema::{CausationEdge, CausationNode};

    #[test]
    fn test_persistence_bar_ordering() {
        let bar1 = PersistenceBar {
            birth: FilterValue::from_millionths(100_000),
            death: Some(FilterValue::from_millionths(200_000)),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(1),
                nodes: vec![NodeId(1)],
            },
            feature_weight: InfluenceWeight::from_millionths(500_000),
        };

        let bar2 = PersistenceBar {
            birth: FilterValue::from_millionths(150_000),
            death: Some(FilterValue::from_millionths(250_000)),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(2),
                nodes: vec![NodeId(2)],
            },
            feature_weight: InfluenceWeight::from_millionths(600_000),
        };

        assert!(bar1 < bar2);
    }

    #[test]
    fn test_persistence_computation() {
        let bar = PersistenceBar {
            birth: FilterValue::from_millionths(100_000),
            death: Some(FilterValue::from_millionths(300_000)),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(1),
                nodes: vec![NodeId(1)],
            },
            feature_weight: InfluenceWeight::from_millionths(500_000),
        };

        let persistence = bar.persistence().unwrap();
        assert_eq!(persistence.millionths, 200_000);

        let midpoint = bar.midpoint();
        assert_eq!(midpoint.millionths, 200_000);

        assert!(!bar.is_infinite());
    }

    #[test]
    fn test_infinite_persistence_bar() {
        let bar = PersistenceBar {
            birth: FilterValue::from_millionths(100_000),
            death: None,
            dimension: 1,
            representative: FeatureRepresentative::Cycle {
                edges: vec![],
                cycle_weight: InfluenceWeight::from_millionths(800_000),
            },
            feature_weight: InfluenceWeight::from_millionths(800_000),
        };

        assert!(bar.persistence().is_none());
        assert!(bar.is_infinite());
        assert_eq!(bar.midpoint().millionths, 100_000);
    }

    #[test]
    fn test_filter_value_operations() {
        let val1 = FilterValue::from_f64(0.5);
        let val2 = FilterValue::from_millionths(500_000);

        assert_eq!(val1, val2);
        assert_eq!(val1.to_f64(), 0.5);
        assert!(val1 > FilterValue::ZERO);
        assert!(val1 < FilterValue::MAX);
    }

    #[test]
    fn test_union_find_operations() {
        let mut uf = UnionFind::new();

        uf.make_set(NodeId(1));
        uf.make_set(NodeId(2));
        uf.make_set(NodeId(3));

        assert_eq!(uf.find(NodeId(1)), NodeId(1));
        assert_eq!(uf.find(NodeId(2)), NodeId(2));

        uf.union(NodeId(1), NodeId(2));
        assert_eq!(uf.find(NodeId(1)), uf.find(NodeId(2)));
        assert_ne!(uf.find(NodeId(1)), uf.find(NodeId(3)));

        uf.union(NodeId(2), NodeId(3));
        assert_eq!(uf.find(NodeId(1)), uf.find(NodeId(3)));
    }

    #[test]
    fn test_persistence_config_default() {
        let config = PersistenceConfig::default();

        assert_eq!(config.max_dimension, 1);
        assert_eq!(config.persistence_threshold.millionths, 10_000);
        assert_eq!(config.filter_type, FilterType::InfluenceWeight);
        assert!(config.detect_cycles);
    }

    #[test]
    fn test_filtration_ordering() {
        let mut filtration = Filtration::new(FilterType::InfluenceWeight);

        filtration.add_node(NodeId(1), FilterValue::from_millionths(200_000));
        filtration.add_node(NodeId(2), FilterValue::from_millionths(100_000));
        filtration.add_edge(
            EdgeId(1),
            NodeId(1),
            NodeId(2),
            FilterValue::from_millionths(150_000),
            InfluenceWeight::from_millionths(500_000),
        );

        filtration.sort();

        // Should be ordered by filter value
        assert_eq!(filtration.simplices[0].filter_value().millionths, 100_000);
        assert_eq!(filtration.simplices[1].filter_value().millionths, 150_000);
        assert_eq!(filtration.simplices[2].filter_value().millionths, 200_000);
    }

    #[test]
    fn test_persistence_computer_creation() {
        let computer = PersistenceComputer::new();
        assert_eq!(computer.config, PersistenceConfig::default());

        let custom_config = PersistenceConfig {
            max_dimension: 2,
            persistence_threshold: FilterValue::from_millionths(50_000),
            filter_type: FilterType::Temporal,
            detect_cycles: false,
        };

        let computer_custom = PersistenceComputer::with_config(custom_config.clone());
        assert_eq!(computer_custom.config, custom_config);
    }

    #[test]
    fn test_feature_representative_ordering() {
        let rep1 = FeatureRepresentative::Component {
            root_node: NodeId(1),
            nodes: vec![NodeId(1), NodeId(2)],
        };

        let rep2 = FeatureRepresentative::Component {
            root_node: NodeId(2),
            nodes: vec![NodeId(2), NodeId(3)],
        };

        assert!(rep1 < rep2);

        let cycle_rep = FeatureRepresentative::Cycle {
            edges: vec![EdgeId(1)],
            cycle_weight: InfluenceWeight::from_millionths(600_000),
        };

        // Component comes before Cycle in enum ordering
        assert!(rep1 < cycle_rep);
    }

    // ---------------------------------------------------------------------------
    // Wasserstein Distance Tests
    // ---------------------------------------------------------------------------

    #[test]
    fn test_wasserstein_distance_identical_diagrams() {
        let diagram = create_test_persistence_diagram();

        let distance = wasserstein_distance(&diagram, &diagram, 2).unwrap();
        assert_eq!(distance, WassersteinDistance::ZERO);

        let distance_l1 = wasserstein_distance(&diagram, &diagram, 1).unwrap();
        assert_eq!(distance_l1, WassersteinDistance::ZERO);
    }

    #[test]
    fn test_wasserstein_distance_vs_empty() {
        let diagram = create_test_persistence_diagram();
        let empty_diagram = create_empty_persistence_diagram();

        let distance = wasserstein_distance(&diagram, &empty_diagram, 2).unwrap();
        assert!(distance > WassersteinDistance::ZERO);

        let distance_reverse = wasserstein_distance(&empty_diagram, &diagram, 2).unwrap();
        assert_eq!(distance, distance_reverse); // Should be symmetric
    }

    #[test]
    fn test_wasserstein_distance_empty_diagrams() {
        let empty1 = create_empty_persistence_diagram();
        let empty2 = create_empty_persistence_diagram();

        let distance = wasserstein_distance(&empty1, &empty2, 2).unwrap();
        assert_eq!(distance, WassersteinDistance::ZERO);
    }

    #[test]
    fn test_wasserstein_distance_different_orders() {
        let diagram1 = create_test_persistence_diagram();
        let diagram2 = create_different_persistence_diagram();

        let distance_l1 = wasserstein_distance(&diagram1, &diagram2, 1).unwrap();
        let distance_l2 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();

        // Matched H0 coordinate deltas of 0.05 and 0.1 plus an unmatched
        // H1 lifetime of 0.3. Take a single root over all dimensions.
        assert_eq!(distance_l1.millionths, 450_000);
        assert_eq!(distance_l2.millionths, 320_156);
    }

    #[test]
    fn test_wasserstein_distance_symmetry() {
        let diagram1 = create_test_persistence_diagram();
        let diagram2 = create_different_persistence_diagram();

        let distance1 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
        let distance2 = wasserstein_distance(&diagram2, &diagram1, 2).unwrap();

        assert_eq!(distance1, distance2); // Distance should be symmetric
    }

    #[test]
    fn test_wasserstein_distance_triangle_inequality() {
        let diagram1 = create_test_persistence_diagram();
        let diagram2 = create_different_persistence_diagram();
        let diagram3 = create_third_persistence_diagram();

        let d12 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
        let d23 = wasserstein_distance(&diagram2, &diagram3, 2).unwrap();
        let d13 = wasserstein_distance(&diagram1, &diagram3, 2).unwrap();

        // Triangle inequality: d(A,C) <= d(A,B) + d(B,C)
        assert!(d13.millionths <= d12.millionths.saturating_add(d23.millionths));
    }

    #[test]
    fn test_wasserstein_distance_invalid_order() {
        let diagram1 = create_test_persistence_diagram();
        let diagram2 = create_different_persistence_diagram();

        let result = wasserstein_distance(&diagram1, &diagram2, 0);
        assert!(result.is_err());
    }

    #[test]
    fn test_wasserstein_distance_value_operations() {
        let dist1 = WassersteinDistance::from_f64(0.5);
        let dist2 = WassersteinDistance::from_millionths(500_000);
        let dist3 = WassersteinDistance::from_f64(0.8);

        assert_eq!(dist1, dist2);
        assert!(dist1 < dist3);
        assert_eq!(dist1.to_f64(), 0.5);

        assert!(WassersteinDistance::ZERO < dist1);
        assert!(dist1 < WassersteinDistance::MAX);
    }

    #[test]
    fn test_point_distance_calculations() {
        let p1 = [WassersteinPoint {
            birth: 100_000,
            death: 300_000,
        }];
        let p2 = [WassersteinPoint {
            birth: 200_000,
            death: 400_000,
        }];
        assert_eq!(dimension_cost(&p1, &p2, 1), BigUint::from(200_000_u64));
        let squared = dimension_cost(&p1, &p2, 2);
        assert_eq!(squared, BigUint::from(20_000_000_000_u64));
        assert_eq!(distance_from_power(squared, 2).millionths, 141_421);
    }

    #[test]
    fn test_bars_to_points_conversion() {
        let bars = [PersistenceBar {
            birth: FilterValue::from_millionths(100_000), // 0.1
            death: Some(FilterValue::from_millionths(300_000)), // 0.3
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(1),
                nodes: vec![NodeId(1)],
            },
            feature_weight: InfluenceWeight::from_millionths(200_000),
        }];

        let bar_refs: Vec<&PersistenceBar> = bars.iter().collect();
        let points = bars_to_points(&bar_refs).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].birth, 100_000);
        assert_eq!(points[0].death, 300_000);
    }

    #[test]
    fn test_power_and_root_functions() {
        for (size, order, expected) in [(2, 3, 8), (10, 2, 100), (1, 100, 1), (0, 5, 0), (1, 10, 1)]
        {
            let input = [WassersteinPoint {
                birth: 0,
                death: size,
            }];
            let cost = dimension_cost(&input, &[], order);
            assert_eq!(cost, BigUint::from(expected as u64));
            assert_eq!(u64::from(distance_from_power(cost, order).millionths), size);
        }
        let largest = [WassersteinPoint {
            birth: 0,
            death: u64::from(u32::MAX),
        }];
        for order in [2, 10, 255] {
            let cost = dimension_cost(&largest, &[], order);
            assert_eq!(cost, BigUint::from(u32::MAX).pow(u32::from(order)));
            assert_eq!(distance_from_power(cost, order), WassersteinDistance::MAX);
        }
    }

    #[test]
    fn exact_transport_matches_all_partial_assignments_of_small_diagrams() {
        // Independent, exponential reference. At each row, enumerate both
        // deletion and every free column, charging leftover columns at the end.
        fn brute(a: &[WassersteinPoint], b: &mut [WassersteinPoint], p: u32) -> u128 {
            let cost = |d: u64| u128::from(d).pow(p);
            let Some((x, rest)) = a.split_first() else {
                return b.iter().map(|y| cost(y.death - y.birth)).sum();
            };
            let mut best = cost(x.death - x.birth) + brute(rest, b, p);
            for j in 0..b.len() {
                b.swap(0, j);
                let candidate = cost(x.birth.abs_diff(b[0].birth))
                    + cost(x.death.abs_diff(b[0].death))
                    + brute(rest, &mut b[1..], p);
                b.swap(0, j);
                best = best.min(candidate);
            }
            best
        }
        let mut state = 0xc422_d011_a70e_f3d3_u64;
        let mut draw = || {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            state >> 32
        };
        for shared_birth in [false, true] {
            let mut make = |n| {
                let mut points = Vec::new();
                for _ in 0..n {
                    let birth = if shared_birth { 12 } else { draw() % 35 };
                    points.push(WassersteinPoint {
                        birth,
                        death: birth + draw() % 29,
                    });
                }
                points.sort_unstable();
                points
            };
            for n in 0..=5 {
                for m in 0..=5 {
                    for _ in 0..4 {
                        let a = make(n);
                        let mut b = make(m);
                        for p in [1, 2, 3, 5] {
                            let expected = BigUint::from(brute(&a, &mut b, u32::from(p)));
                            assert_eq!(dimension_cost(&a, &b, p), expected, "{a:?} {b:?} p={p}");
                            assert_eq!(dimension_cost(&b, &a, p), expected);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn test_extract_bars_by_dimension() {
        let bars = vec![
            PersistenceBar {
                birth: FilterValue::from_millionths(100_000),
                death: Some(FilterValue::from_millionths(200_000)),
                dimension: 0,
                representative: FeatureRepresentative::Component {
                    root_node: NodeId(1),
                    nodes: vec![NodeId(1)],
                },
                feature_weight: InfluenceWeight::from_millionths(100_000),
            },
            PersistenceBar {
                birth: FilterValue::from_millionths(150_000),
                death: Some(FilterValue::from_millionths(250_000)),
                dimension: 1,
                representative: FeatureRepresentative::Cycle {
                    edges: vec![EdgeId(1)],
                    cycle_weight: InfluenceWeight::from_millionths(200_000),
                },
                feature_weight: InfluenceWeight::from_millionths(200_000),
            },
            PersistenceBar {
                birth: FilterValue::from_millionths(300_000),
                death: Some(FilterValue::from_millionths(400_000)),
                dimension: 0,
                representative: FeatureRepresentative::Component {
                    root_node: NodeId(2),
                    nodes: vec![NodeId(2)],
                },
                feature_weight: InfluenceWeight::from_millionths(100_000),
            },
        ];

        let by_dimension = extract_bars_by_dimension(&bars);

        assert_eq!(by_dimension[&0].len(), 2); // Two 0-dimensional bars
        assert_eq!(by_dimension[&1].len(), 1); // One 1-dimensional bar
        assert!(!by_dimension.contains_key(&2)); // No 2-dimensional bars
    }

    #[test]
    fn test_wasserstein_distance_determinism() {
        let diagram1 = create_test_persistence_diagram();
        let diagram2 = create_different_persistence_diagram();

        // Run the same computation multiple times
        let distance1 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
        let distance2 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();
        let distance3 = wasserstein_distance(&diagram1, &diagram2, 2).unwrap();

        // Should always get the same result (deterministic)
        assert_eq!(distance1, distance2);
        assert_eq!(distance2, distance3);
    }

    #[test]
    fn test_sum_total_persistence() {
        let bars = [
            PersistenceBar {
                birth: FilterValue::from_millionths(100_000),
                death: Some(FilterValue::from_millionths(300_000)), // Persistence = 200_000
                dimension: 0,
                representative: FeatureRepresentative::Component {
                    root_node: NodeId(1),
                    nodes: vec![NodeId(1)],
                },
                feature_weight: InfluenceWeight::from_millionths(200_000),
            },
            PersistenceBar {
                birth: FilterValue::from_millionths(200_000),
                death: Some(FilterValue::from_millionths(500_000)), // Persistence = 300_000
                dimension: 0,
                representative: FeatureRepresentative::Component {
                    root_node: NodeId(2),
                    nodes: vec![NodeId(2)],
                },
                feature_weight: InfluenceWeight::from_millionths(300_000),
            },
        ];

        let bar_refs: Vec<&PersistenceBar> = bars.iter().collect();
        let points = bars_to_points(&bar_refs).unwrap();
        let total_l1 = distance_from_power(dimension_cost(&points, &[], 1), 1);
        assert_eq!(total_l1.millionths, 500_000); // 200_000 + 300_000

        let total_l2 = distance_from_power(dimension_cost(&points, &[], 2), 2);
        // sqrt(200_000^2 + 300_000^2) = sqrt(130_000_000_000) ≈ 360_555
        assert_eq!(total_l2.millionths, 360_555);
    }

    #[test]
    fn test_infinite_bars_handling() {
        let bars = [PersistenceBar {
            birth: FilterValue::from_millionths(100_000),
            death: None, // Infinite bar
            dimension: 1,
            representative: FeatureRepresentative::Cycle {
                edges: vec![EdgeId(1)],
                cycle_weight: InfluenceWeight::from_millionths(800_000),
            },
            feature_weight: InfluenceWeight::from_millionths(800_000),
        }];

        let bar_refs: Vec<&PersistenceBar> = bars.iter().collect();
        let points = bars_to_points(&bar_refs).unwrap();
        let total = distance_from_power(dimension_cost(&points, &[], 2), 2);
        assert_eq!(total.millionths, 1_000_000); // Infinite bars contribute 1.0
    }

    // Helper functions for tests

    fn create_test_persistence_diagram() -> PersistenceDiagram {
        PersistenceDiagram {
            schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
            bars: vec![
                PersistenceBar {
                    birth: FilterValue::from_millionths(100_000),
                    death: Some(FilterValue::from_millionths(300_000)),
                    dimension: 0,
                    representative: FeatureRepresentative::Component {
                        root_node: NodeId(1),
                        nodes: vec![NodeId(1)],
                    },
                    feature_weight: InfluenceWeight::from_millionths(200_000),
                },
                PersistenceBar {
                    birth: FilterValue::from_millionths(200_000),
                    death: Some(FilterValue::from_millionths(500_000)),
                    dimension: 1,
                    representative: FeatureRepresentative::Cycle {
                        edges: vec![EdgeId(1)],
                        cycle_weight: InfluenceWeight::from_millionths(400_000),
                    },
                    feature_weight: InfluenceWeight::from_millionths(400_000),
                },
            ],
            source_graph_hash: ContentHash::compute(b"test_graph"),
            content_hash: ContentHash::compute(b"test_diagram"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"test_key", b"test_data"),
            computation_metadata: ComputationMetadata {
                algorithm: "test".to_string(),
                node_count: 3,
                edge_count: 2,
                computation_time_us: 1000,
                feature_counts: {
                    let mut counts = BTreeMap::new();
                    counts.insert(0, 1);
                    counts.insert(1, 1);
                    counts
                },
                filter_range: (
                    FilterValue::from_millionths(100_000),
                    FilterValue::from_millionths(500_000),
                ),
            },
        }
    }

    fn create_different_persistence_diagram() -> PersistenceDiagram {
        PersistenceDiagram {
            schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
            bars: vec![PersistenceBar {
                birth: FilterValue::from_millionths(150_000),
                death: Some(FilterValue::from_millionths(400_000)),
                dimension: 0,
                representative: FeatureRepresentative::Component {
                    root_node: NodeId(2),
                    nodes: vec![NodeId(2), NodeId(3)],
                },
                feature_weight: InfluenceWeight::from_millionths(250_000),
            }],
            source_graph_hash: ContentHash::compute(b"different_graph"),
            content_hash: ContentHash::compute(b"different_diagram"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"test_key", b"different_data"),
            computation_metadata: ComputationMetadata {
                algorithm: "test".to_string(),
                node_count: 2,
                edge_count: 1,
                computation_time_us: 800,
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

    fn create_third_persistence_diagram() -> PersistenceDiagram {
        PersistenceDiagram {
            schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
            bars: vec![
                PersistenceBar {
                    birth: FilterValue::from_millionths(250_000),
                    death: Some(FilterValue::from_millionths(600_000)),
                    dimension: 0,
                    representative: FeatureRepresentative::Component {
                        root_node: NodeId(3),
                        nodes: vec![NodeId(3)],
                    },
                    feature_weight: InfluenceWeight::from_millionths(350_000),
                },
                PersistenceBar {
                    birth: FilterValue::from_millionths(300_000),
                    death: None, // Infinite persistence
                    dimension: 1,
                    representative: FeatureRepresentative::Cycle {
                        edges: vec![EdgeId(2), EdgeId(3)],
                        cycle_weight: InfluenceWeight::from_millionths(700_000),
                    },
                    feature_weight: InfluenceWeight::from_millionths(700_000),
                },
            ],
            source_graph_hash: ContentHash::compute(b"third_graph"),
            content_hash: ContentHash::compute(b"third_diagram"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"test_key", b"third_data"),
            computation_metadata: ComputationMetadata {
                algorithm: "test".to_string(),
                node_count: 4,
                edge_count: 3,
                computation_time_us: 1200,
                feature_counts: {
                    let mut counts = BTreeMap::new();
                    counts.insert(0, 1);
                    counts.insert(1, 1);
                    counts
                },
                filter_range: (
                    FilterValue::from_millionths(250_000),
                    FilterValue::from_millionths(600_000),
                ),
            },
        }
    }

    fn create_empty_persistence_diagram() -> PersistenceDiagram {
        PersistenceDiagram {
            schema_version: PERSISTENCE_DIAGRAM_SCHEMA_VERSION.to_string(),
            bars: vec![],
            source_graph_hash: ContentHash::compute(b"empty_graph"),
            content_hash: ContentHash::compute(b"empty_diagram"),
            authenticity_hash: AuthenticityHash::compute_keyed(b"test_key", b"empty_data"),
            computation_metadata: ComputationMetadata {
                algorithm: "test".to_string(),
                node_count: 0,
                edge_count: 0,
                computation_time_us: 100,
                feature_counts: BTreeMap::new(),
                filter_range: (FilterValue::ZERO, FilterValue::ZERO),
            },
        }
    }

    // ---------------------------------------------------------------------------
    // End-to-end `compute_diagram` tests (NN.1 entry point)
    //
    // These exercise the actual extraction path on real CausationGraphs. The
    // load-bearing invariant is determinism: same DAG -> byte-identical diagram,
    // because NN.2 Wasserstein comparisons treat the diagram fingerprint as a
    // stable identity for historical incidents.
    // ---------------------------------------------------------------------------

    fn build_evidence_node(id: u64, ts: u64) -> CausationNode {
        use crate::causation_graph_schema::NodeType;
        use crate::minimal_causal_set_inference::{CausalDependency, DecisionFactor};
        CausationNode {
            id: NodeId(id),
            node_type: NodeType::EvidenceAtom {
                dependency: CausalDependency {
                    evidence_atom_id: format!("atom-{id}"),
                    evidence_type: "test_evidence".to_string(),
                    influenced_factor: DecisionFactor::PosteriorProbability,
                    influence_magnitude_millionths: 500_000,
                    evidence_content_hash: ContentHash::compute(format!("ev-{id}").as_bytes()),
                },
                evidence_hash: ContentHash::compute(format!("evh-{id}").as_bytes()),
                confidence_millionths: 900_000,
            },
            content_hash: ContentHash::compute(format!("node-{id}").as_bytes()),
            authenticity_hash: AuthenticityHash::compute_keyed(b"node", format!("{id}").as_bytes()),
            timestamp_ns: ts,
            metadata: BTreeMap::new(),
        }
    }

    fn build_edge(id: u64, src: u64, tgt: u64, weight_millionths: u32, ts: u64) -> CausationEdge {
        use crate::causation_graph_schema::CausationType;
        CausationEdge {
            id: EdgeId(id),
            source: NodeId(src),
            target: NodeId(tgt),
            weight: InfluenceWeight::from_millionths(weight_millionths),
            causation_type: CausationType::Direct,
            content_hash: ContentHash::compute(format!("edge-{id}").as_bytes()),
            timestamp_ns: ts,
            metadata: BTreeMap::new(),
        }
    }

    /// Build an acyclic chain DAG with `node_count` nodes (N1 -> N2 -> ... ).
    fn build_chain_dag(node_count: u64) -> CausationGraph {
        let mut graph = CausationGraph::new();
        for i in 1..=node_count {
            graph
                .add_node(build_evidence_node(i, 1_000_000 * i))
                .unwrap();
        }
        for i in 1..node_count {
            graph
                .add_edge(build_edge(i, i, i + 1, 250_000, 3_000_000 * i))
                .unwrap();
        }
        graph
    }

    #[test]
    fn test_content_hash_excludes_computation_time() {
        // Precise regression guard: the content hash must NOT depend on the
        // volatile `computation_time_us` telemetry field. Two diagrams that
        // differ ONLY in timing must hash identically, otherwise the diagram
        // fingerprint is non-deterministic and Wasserstein-based incident
        // matching becomes meaningless.
        let computer = PersistenceComputer::new();
        let bars = vec![PersistenceBar {
            birth: FilterValue::from_millionths(0),
            death: Some(FilterValue::from_millionths(750_000)),
            dimension: 0,
            representative: FeatureRepresentative::Component {
                root_node: NodeId(2),
                nodes: vec![NodeId(2)],
            },
            feature_weight: InfluenceWeight::from_millionths(100_000),
        }];

        let make_meta = |time_us: u64| ComputationMetadata {
            algorithm: "ripser-style".to_string(),
            node_count: 2,
            edge_count: 1,
            computation_time_us: time_us,
            feature_counts: BTreeMap::new(),
            filter_range: (FilterValue::ZERO, FilterValue::from_millionths(750_000)),
        };

        let hash_fast = computer.compute_diagram_hash(&bars, &make_meta(1)).unwrap();
        let hash_slow = computer
            .compute_diagram_hash(&bars, &make_meta(999_999))
            .unwrap();

        assert_eq!(
            hash_fast, hash_slow,
            "content_hash must be invariant to computation_time_us"
        );
    }

    #[test]
    fn test_compute_diagram_end_to_end_deterministic() {
        // Same DAG computed twice must yield a byte-identical diagram identity.
        let graph = build_chain_dag(3);
        let computer = PersistenceComputer::new();

        let diagram_a = computer.compute_diagram(&graph).unwrap();
        let diagram_b = computer.compute_diagram(&graph).unwrap();

        assert_eq!(
            diagram_a.content_hash, diagram_b.content_hash,
            "content_hash must be deterministic across runs"
        );
        assert_eq!(
            diagram_a.authenticity_hash, diagram_b.authenticity_hash,
            "authenticity_hash (derived from content_hash) must be deterministic"
        );
        assert_eq!(diagram_a.bars, diagram_b.bars, "bars must be deterministic");
        assert_eq!(
            diagram_a.computation_metadata.feature_counts,
            diagram_b.computation_metadata.feature_counts
        );
    }

    #[test]
    fn test_compute_diagram_known_small_dag() {
        // A 2-node chain N1 -> N2 under the InfluenceWeight filtration:
        //   - both nodes are born at filter value 0
        //   - the edge (inverted weight = 1_000_000 - 250_000 = 750_000) merges
        //     the two components, killing the younger root (N2) at 750_000
        //   - one connected component survives forever (infinite bar)
        let graph = build_chain_dag(2);
        let diagram = PersistenceComputer::new().compute_diagram(&graph).unwrap();

        assert_eq!(diagram.computation_metadata.node_count, 2);
        assert_eq!(diagram.computation_metadata.edge_count, 1);
        assert_eq!(diagram.bars.len(), 2, "two 0-dim bars expected");
        assert!(
            diagram.bars.iter().all(|b| b.dimension == 0),
            "a 2-node chain has no 1-cycles"
        );

        let infinite: Vec<_> = diagram.bars.iter().filter(|b| b.is_infinite()).collect();
        assert_eq!(infinite.len(), 1, "exactly one component survives forever");

        let finite: Vec<_> = diagram.bars.iter().filter(|b| !b.is_infinite()).collect();
        assert_eq!(finite.len(), 1);
        assert_eq!(
            finite[0].death.unwrap().millionths,
            750_000,
            "merge happens at the inverted edge weight"
        );
    }

    #[test]
    fn test_compute_diagram_distinct_graphs_distinct_hash() {
        let computer = PersistenceComputer::new();
        let small = computer.compute_diagram(&build_chain_dag(2)).unwrap();
        let large = computer.compute_diagram(&build_chain_dag(3)).unwrap();
        assert_ne!(
            small.content_hash, large.content_hash,
            "structurally different DAGs must produce different diagram hashes"
        );
    }

    #[test]
    fn test_cycle_representative_edges_are_computed() {
        // Regression guard for the former `edges: vec![]` stub: a triangle
        // (1-2, 2-3, 3-1) has exactly one 1-dimensional homology cycle, and its
        // representative must enumerate the three edges that form the loop —
        // the two spanning-tree edges plus the closing edge.
        let computer = PersistenceComputer::new();
        assert!(
            computer.config.detect_cycles,
            "default config must detect cycles for this test to be meaningful"
        );

        let mut filtration = Filtration::new(FilterType::InfluenceWeight);
        filtration.add_node(NodeId(1), FilterValue::from_millionths(0));
        filtration.add_node(NodeId(2), FilterValue::from_millionths(0));
        filtration.add_node(NodeId(3), FilterValue::from_millionths(0));
        // Explicit ascending filter values so the closing edge (12) is processed
        // last, after 10 and 11 have built the spanning tree 1-2-3.
        filtration.add_edge(
            EdgeId(10),
            NodeId(1),
            NodeId(2),
            FilterValue::from_millionths(100_000),
            InfluenceWeight::from_millionths(100_000),
        );
        filtration.add_edge(
            EdgeId(11),
            NodeId(2),
            NodeId(3),
            FilterValue::from_millionths(200_000),
            InfluenceWeight::from_millionths(100_000),
        );
        filtration.add_edge(
            EdgeId(12),
            NodeId(3),
            NodeId(1),
            FilterValue::from_millionths(300_000),
            InfluenceWeight::from_millionths(100_000),
        );
        filtration.sort();

        let bars = computer.compute_persistence_bars(&filtration).unwrap();
        let cycle = bars
            .iter()
            .find(|b| b.dimension == 1)
            .expect("triangle filtration must produce one 1-D cycle feature");

        match &cycle.representative {
            FeatureRepresentative::Cycle { edges, .. } => {
                let mut ids: Vec<u64> = edges.iter().map(|e| e.0).collect();
                ids.sort_unstable();
                assert_eq!(
                    ids,
                    vec![10, 11, 12],
                    "cycle representative must contain exactly the triangle's three edges, \
                     not the empty placeholder"
                );
            }
            other => panic!("expected a Cycle representative, got {other:?}"),
        }
    }

    #[test]
    fn test_spanning_tree_path_edges_reconstructs_unique_path() {
        // Direct unit test of the path reconstruction over a small spanning
        // tree: 1-2 (e100), 2-3 (e101), 3-4 (e102). The path 1 -> 4 must
        // traverse all three edges in order; an identical endpoint yields none.
        let mut adjacency: BTreeMap<NodeId, Vec<(NodeId, EdgeId)>> = BTreeMap::new();
        let mut link = |a: u64, b: u64, e: u64| {
            adjacency
                .entry(NodeId(a))
                .or_default()
                .push((NodeId(b), EdgeId(e)));
            adjacency
                .entry(NodeId(b))
                .or_default()
                .push((NodeId(a), EdgeId(e)));
        };
        link(1, 2, 100);
        link(2, 3, 101);
        link(3, 4, 102);

        let path = spanning_tree_path_edges(&adjacency, NodeId(1), NodeId(4));
        assert_eq!(
            path,
            vec![EdgeId(100), EdgeId(101), EdgeId(102)],
            "path 1->4 must list edges in traversal order"
        );

        assert!(
            spanning_tree_path_edges(&adjacency, NodeId(2), NodeId(2)).is_empty(),
            "path between a node and itself is empty"
        );

        // Reverse direction yields the reversed edge order.
        let reverse = spanning_tree_path_edges(&adjacency, NodeId(4), NodeId(1));
        assert_eq!(reverse, vec![EdgeId(102), EdgeId(101), EdgeId(100)]);
    }
}
