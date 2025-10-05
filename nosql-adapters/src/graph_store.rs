//! Graph store abstraction layer for graph databases
//!
//! This module provides a unified interface for graph database operations,
//! supporting property graph models with nodes, edges, and paths. It can be
//! implemented by Neo4j, ArangoDB, and other graph databases.
//!
//! # Features
//!
//! - **Node Operations**: Create, read, update, and delete graph nodes
//! - **Edge Operations**: Manage relationships between nodes
//! - **Graph Traversal**: Navigate graph structures with various patterns
//! - **Pattern Matching**: Cypher-like query capabilities
//! - **Graph Algorithms**: PageRank, centrality, community detection
//! - **Type Safety**: Strongly-typed Rust interfaces for all operations
//!
//! # Example
//!
//! ```rust,no_run
//! use nosql_adapters::graph_store::{GraphStore, Node, Edge, TraversalPattern};
//! use std::collections::HashMap;
//!
//! # async fn example(store: &impl GraphStore) -> nosql_adapters::Result<()> {
//! // Create nodes
//! let alice = store.create_node(
//!     &["User", "Person"],
//!     HashMap::from([
//!         ("name".to_string(), "Alice".into()),
//!         ("age".to_string(), 30.into()),
//!     ])
//! ).await?;
//!
//! let bob = store.create_node(
//!     &["User", "Person"],
//!     HashMap::from([
//!         ("name".to_string(), "Bob".into()),
//!         ("age".to_string(), 25.into()),
//!     ])
//! ).await?;
//!
//! // Create relationship
//! let friendship = store.create_edge(
//!     &alice.id,
//!     &bob.id,
//!     "FRIENDS_WITH",
//!     HashMap::from([
//!         ("since".to_string(), "2020-01-15".into()),
//!     ])
//! ).await?;
//!
//! // Traverse graph
//! let pattern = TraversalPattern::OutgoingEdges {
//!     edge_types: vec!["FRIENDS_WITH".to_string()],
//! };
//! let paths = store.traverse(&alice.id, pattern, 2).await?;
//! # Ok(())
//! # }
//! ```

use std::collections::HashMap;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use universal_db_core::{Value, Result as CoreResult};

use crate::error::{NoSqlError, Result};
use universal_db_core::abstraction::result_set::{ResultSet, ResultSetBuilder, Row, ColumnMetadata, SqlType};

// ============================================================================
// Core Graph Types
// ============================================================================

/// Represents a node in a graph database
///
/// A node is a fundamental entity in a graph with labels (types) and properties.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Node {
    /// Unique identifier for the node
    pub id: String,
    
    /// Labels/types associated with the node (e.g., "User", "Person")
    pub labels: Vec<String>,
    
    /// Key-value properties of the node
    pub properties: HashMap<String, Value>,
}

impl Node {
    /// Create a new node with the given ID and labels
    ///
    /// # Arguments
    ///
    /// * `id` - Unique identifier for the node
    /// * `labels` - Labels to assign to the node
    ///
    /// # Example
    ///
    /// ```rust
    /// use nosql_adapters::graph_store::Node;
    ///
    /// let node = Node::new("user:1", vec!["User".to_string(), "Person".to_string()]);
    /// ```
    #[must_use]
    pub fn new(id: impl Into<String>, labels: Vec<String>) -> Self {
        Self {
            id: id.into(),
            labels,
            properties: HashMap::new(),
        }
    }

    /// Add a label to the node
    ///
    /// # Arguments
    ///
    /// * `label` - Label to add
    pub fn add_label(&mut self, label: impl Into<String>) {
        let label = label.into();
        if !self.labels.contains(&label) {
            self.labels.push(label);
        }
    }

    /// Set a property on the node
    ///
    /// # Arguments
    ///
    /// * `key` - Property key
    /// * `value` - Property value
    pub fn set_property(&mut self, key: impl Into<String>, value: Value) {
        self.properties.insert(key.into(), value);
    }

    /// Get a property from the node
    ///
    /// # Arguments
    ///
    /// * `key` - Property key
    ///
    /// # Returns
    ///
    /// The property value if it exists, None otherwise
    #[must_use]
    pub fn get_property(&self, key: &str) -> Option<&Value> {
        self.properties.get(key)
    }

    /// Check if the node has a specific label
    ///
    /// # Arguments
    ///
    /// * `label` - Label to check
    #[must_use]
    pub fn has_label(&self, label: &str) -> bool {
        self.labels.iter().any(|l| l == label)
    }

    /// Remove a property from the node
    ///
    /// # Arguments
    ///
    /// * `key` - Property key to remove
    ///
    /// # Returns
    ///
    /// The removed value if it existed
    pub fn remove_property(&mut self, key: &str) -> Option<Value> {
        self.properties.remove(key)
    }
}

/// Represents an edge (relationship) in a graph database
///
/// An edge connects two nodes and has a type and optional properties.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Edge {
    /// Unique identifier for the edge
    pub id: String,
    
    /// ID of the source node
    pub from: String,
    
    /// ID of the target node
    pub to: String,
    
    /// Type of the relationship (e.g., "FRIENDS_WITH", "LIKES")
    pub edge_type: String,
    
    /// Key-value properties of the edge
    pub properties: HashMap<String, Value>,
}

impl Edge {
    /// Create a new edge
    ///
    /// # Arguments
    ///
    /// * `id` - Unique identifier for the edge
    /// * `from` - Source node ID
    /// * `to` - Target node ID
    /// * `edge_type` - Type of the relationship
    ///
    /// # Example
    ///
    /// ```rust
    /// use nosql_adapters::graph_store::Edge;
    ///
    /// let edge = Edge::new("edge:1", "user:1", "user:2", "FRIENDS_WITH");
    /// ```
    #[must_use]
    pub fn new(
        id: impl Into<String>,
        from: impl Into<String>,
        to: impl Into<String>,
        edge_type: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            from: from.into(),
            to: to.into(),
            edge_type: edge_type.into(),
            properties: HashMap::new(),
        }
    }

    /// Set a property on the edge
    ///
    /// # Arguments
    ///
    /// * `key` - Property key
    /// * `value` - Property value
    pub fn set_property(&mut self, key: impl Into<String>, value: Value) {
        self.properties.insert(key.into(), value);
    }

    /// Get a property from the edge
    ///
    /// # Arguments
    ///
    /// * `key` - Property key
    ///
    /// # Returns
    ///
    /// The property value if it exists, None otherwise
    #[must_use]
    pub fn get_property(&self, key: &str) -> Option<&Value> {
        self.properties.get(key)
    }

    /// Remove a property from the edge
    ///
    /// # Arguments
    ///
    /// * `key` - Property key to remove
    ///
    /// # Returns
    ///
    /// The removed value if it existed
    pub fn remove_property(&mut self, key: &str) -> Option<Value> {
        self.properties.remove(key)
    }
}

/// Represents a path through a graph
///
/// A path is a sequence of alternating nodes and edges.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Path {
    /// Nodes in the path (ordered)
    pub nodes: Vec<Node>,
    
    /// Edges connecting the nodes (ordered)
    pub edges: Vec<Edge>,
    
    /// Length of the path (number of edges)
    pub length: usize,
}

impl Path {
    /// Create a new empty path
    #[must_use]
    pub fn new() -> Self {
        Self {
            nodes: Vec::new(),
            edges: Vec::new(),
            length: 0,
        }
    }

    /// Create a path starting with a single node
    ///
    /// # Arguments
    ///
    /// * `start_node` - The starting node
    #[must_use]
    pub fn with_start(start_node: Node) -> Self {
        Self {
            nodes: vec![start_node],
            edges: Vec::new(),
            length: 0,
        }
    }

    /// Add a segment (edge and node) to the path
    ///
    /// # Arguments
    ///
    /// * `edge` - The edge to add
    /// * `node` - The destination node
    ///
    /// # Errors
    ///
    /// Returns an error if the edge doesn't connect properly to the last node
    pub fn add_segment(&mut self, edge: Edge, node: Node) -> Result<()> {
        if let Some(last_node) = self.nodes.last() {
            if edge.from != last_node.id {
                return Err(NoSqlError::InvalidQuery(format!(
                    "Edge does not connect to last node: expected from={}, got from={}",
                    last_node.id, edge.from
                )));
            }
            if edge.to != node.id {
                return Err(NoSqlError::InvalidQuery(format!(
                    "Edge does not connect to new node: expected to={}, got to={}",
                    node.id, edge.to
                )));
            }
        }

        self.edges.push(edge);
        self.nodes.push(node);
        self.length += 1;
        Ok(())
    }

    /// Reverse the direction of the path
    ///
    /// # Returns
    ///
    /// A new path with reversed direction
    #[must_use]
    pub fn reverse(&self) -> Self {
        let mut reversed_nodes = self.nodes.clone();
        reversed_nodes.reverse();

        let reversed_edges: Vec<Edge> = self.edges.iter().rev().map(|edge| {
            Edge {
                id: edge.id.clone(),
                from: edge.to.clone(),
                to: edge.from.clone(),
                edge_type: edge.edge_type.clone(),
                properties: edge.properties.clone(),
            }
        }).collect();

        Self {
            nodes: reversed_nodes,
            edges: reversed_edges,
            length: self.length,
        }
    }

    /// Get the start node of the path
    #[must_use]
    pub fn start_node(&self) -> Option<&Node> {
        self.nodes.first()
    }

    /// Get the end node of the path
    #[must_use]
    pub fn end_node(&self) -> Option<&Node> {
        self.nodes.last()
    }

    /// Check if the path is empty
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl Default for Path {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Graph Query Types
// ============================================================================

/// Graph traversal pattern specification
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum TraversalPattern {
    /// Follow outgoing edges from nodes
    OutgoingEdges {
        /// Types of edges to follow (empty means all types)
        edge_types: Vec<String>,
    },
    
    /// Follow incoming edges to nodes
    IncomingEdges {
        /// Types of edges to follow (empty means all types)
        edge_types: Vec<String>,
    },
    
    /// Follow edges in both directions
    BothDirections {
        /// Types of edges to follow (empty means all types)
        edge_types: Vec<String>,
    },
    
    /// Custom traversal pattern (database-specific query)
    Custom(String),
}

/// Direction for graph traversal
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Direction {
    /// Follow outgoing edges
    Outgoing,
    
    /// Follow incoming edges
    Incoming,
    
    /// Follow edges in both directions
    Both,
}

/// Cypher-like query builder for graph databases
#[derive(Debug, Clone)]
pub struct GraphQuery {
    match_clauses: Vec<String>,
    where_clauses: Vec<String>,
    return_fields: Vec<String>,
    order_by: Vec<String>,
    limit: Option<u64>,
    skip: Option<u64>,
}

impl GraphQuery {
    /// Create a new graph query builder
    #[must_use]
    pub fn new() -> Self {
        Self {
            match_clauses: Vec::new(),
            where_clauses: Vec::new(),
            return_fields: Vec::new(),
            order_by: Vec::new(),
            limit: None,
            skip: None,
        }
    }

    /// Add a MATCH clause for nodes
    ///
    /// # Arguments
    ///
    /// * `pattern` - Match pattern (e.g., "(n:User)")
    #[must_use]
    pub fn match_nodes(mut self, pattern: impl Into<String>) -> Self {
        self.match_clauses.push(pattern.into());
        self
    }

    /// Add a WHERE clause
    ///
    /// # Arguments
    ///
    /// * `condition` - WHERE condition
    #[must_use]
    pub fn where_clause(mut self, condition: impl Into<String>) -> Self {
        self.where_clauses.push(condition.into());
        self
    }

    /// Add fields to return
    ///
    /// # Arguments
    ///
    /// * `fields` - Fields to return
    #[must_use]
    pub fn return_fields(mut self, fields: &[&str]) -> Self {
        self.return_fields.extend(fields.iter().map(|s| (*s).to_string()));
        self
    }

    /// Add ORDER BY clause
    ///
    /// # Arguments
    ///
    /// * `field` - Field to order by
    /// * `ascending` - Sort direction
    #[must_use]
    pub fn order_by(mut self, field: impl Into<String>, ascending: bool) -> Self {
        let direction = if ascending { "ASC" } else { "DESC" };
        self.order_by.push(format!("{} {}", field.into(), direction));
        self
    }

    /// Set LIMIT
    ///
    /// # Arguments
    ///
    /// * `limit` - Maximum number of results
    #[must_use]
    pub fn limit(mut self, limit: u64) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Set SKIP (offset)
    ///
    /// # Arguments
    ///
    /// * `skip` - Number of results to skip
    #[must_use]
    pub fn skip(mut self, skip: u64) -> Self {
        self.skip = Some(skip);
        self
    }

    /// Build the final query string
    ///
    /// # Returns
    ///
    /// The constructed query string
    ///
    /// # Errors
    ///
    /// Returns an error if the query is invalid
    pub fn build(&self) -> Result<String> {
        if self.match_clauses.is_empty() {
            return Err(NoSqlError::InvalidQuery(
                "Query must have at least one MATCH clause".to_string()
            ));
        }

        let mut query = String::new();

        // MATCH clauses
        query.push_str("MATCH ");
        query.push_str(&self.match_clauses.join(", "));

        // WHERE clauses
        if !self.where_clauses.is_empty() {
            query.push_str(" WHERE ");
            query.push_str(&self.where_clauses.join(" AND "));
        }

        // RETURN clause
        if !self.return_fields.is_empty() {
            query.push_str(" RETURN ");
            query.push_str(&self.return_fields.join(", "));
        } else {
            query.push_str(" RETURN *");
        }

        // ORDER BY
        if !self.order_by.is_empty() {
            query.push_str(" ORDER BY ");
            query.push_str(&self.order_by.join(", "));
        }

        // SKIP
        if let Some(skip) = self.skip {
            query.push_str(&format!(" SKIP {}", skip));
        }

        // LIMIT
        if let Some(limit) = self.limit {
            query.push_str(&format!(" LIMIT {}", limit));
        }

        Ok(query)
    }
}

impl Default for GraphQuery {
    fn default() -> Self {
        Self::new()
    }
}

/// Query result record containing mixed types
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    /// Fields in the record mapped by name
    pub fields: HashMap<String, RecordValue>,
}

impl Record {
    /// Create a new empty record
    #[must_use]
    pub fn new() -> Self {
        Self {
            fields: HashMap::new(),
        }
    }

    /// Insert a field into the record
    ///
    /// # Arguments
    ///
    /// * `name` - Field name
    /// * `value` - Field value
    pub fn insert(&mut self, name: impl Into<String>, value: RecordValue) {
        self.fields.insert(name.into(), value);
    }

    /// Get a field from the record
    ///
    /// # Arguments
    ///
    /// * `name` - Field name
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&RecordValue> {
        self.fields.get(name)
    }
}

impl Default for Record {
    fn default() -> Self {
        Self::new()
    }
}

/// Values that can appear in query result records
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RecordValue {
    /// A graph node
    Node(Node),
    
    /// A graph edge
    Edge(Edge),
    
    /// A graph path
    Path(Path),
    
    /// A scalar value
    Scalar(Value),
}

// ============================================================================
// Graph Algorithm Types
// ============================================================================

/// Community detection algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CommunityAlgorithm {
    /// Louvain method for community detection
    Louvain,
    
    /// Label propagation algorithm
    LabelPropagation,
    
    /// Connected components algorithm
    ConnectedComponents,
}

/// Centrality algorithms
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CentralityAlgorithm {
    /// Degree centrality
    Degree,
    
    /// Betweenness centrality
    Betweenness,
    
    /// Closeness centrality
    Closeness,
    
    /// Eigenvector centrality
    Eigenvector,
}

// ============================================================================
// GraphStore Trait
// ============================================================================

/// Unified interface for graph database operations
///
/// This trait provides a database-agnostic API for working with graph databases,
/// supporting nodes, edges, traversals, and graph algorithms.
#[async_trait]
pub trait GraphStore: Send + Sync {
    // ========================================================================
    // Node Operations
    // ========================================================================

    /// Create a new node in the graph
    ///
    /// # Arguments
    ///
    /// * `labels` - Labels to assign to the node
    /// * `properties` - Initial properties for the node
    ///
    /// # Returns
    ///
    /// The created node with its assigned ID
    ///
    /// # Errors
    ///
    /// Returns an error if the node creation fails
    async fn create_node(
        &self,
        labels: &[&str],
        properties: HashMap<String, Value>,
    ) -> Result<Node>;

    /// Get a node by its ID
    ///
    /// # Arguments
    ///
    /// * `id` - Node ID
    ///
    /// # Returns
    ///
    /// The node if found, None otherwise
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn get_node(&self, id: &str) -> Result<Option<Node>>;

    /// Find nodes matching labels and filter criteria
    ///
    /// # Arguments
    ///
    /// * `labels` - Labels to match (empty means any label)
    /// * `filter` - Property filter criteria
    ///
    /// # Returns
    ///
    /// Vector of matching nodes
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn find_nodes(
        &self,
        labels: Vec<String>,
        filter: HashMap<String, Value>,
    ) -> Result<Vec<Node>>;

    /// Update a node's properties
    ///
    /// # Arguments
    ///
    /// * `id` - Node ID
    /// * `properties` - Properties to update
    ///
    /// # Errors
    ///
    /// Returns an error if the update fails
    async fn update_node(&self, id: &str, properties: HashMap<String, Value>) -> Result<()>;

    /// Delete a node from the graph
    ///
    /// # Arguments
    ///
    /// * `id` - Node ID
    ///
    /// # Returns
    ///
    /// True if the node was deleted, false if it didn't exist
    ///
    /// # Errors
    ///
    /// Returns an error if the deletion fails
    async fn delete_node(&self, id: &str) -> Result<bool>;

    // ========================================================================
    // Edge Operations
    // ========================================================================

    /// Create a new edge between two nodes
    ///
    /// # Arguments
    ///
    /// * `from` - Source node ID
    /// * `to` - Target node ID
    /// * `edge_type` - Type of the relationship
    /// * `properties` - Initial properties for the edge
    ///
    /// # Returns
    ///
    /// The created edge with its assigned ID
    ///
    /// # Errors
    ///
    /// Returns an error if the edge creation fails
    async fn create_edge(
        &self,
        from: &str,
        to: &str,
        edge_type: &str,
        properties: HashMap<String, Value>,
    ) -> Result<Edge>;

    /// Get an edge by its ID
    ///
    /// # Arguments
    ///
    /// * `id` - Edge ID
    ///
    /// # Returns
    ///
    /// The edge if found, None otherwise
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn get_edge(&self, id: &str) -> Result<Option<Edge>>;

    /// Delete an edge from the graph
    ///
    /// # Arguments
    ///
    /// * `id` - Edge ID
    ///
    /// # Returns
    ///
    /// True if the edge was deleted, false if it didn't exist
    ///
    /// # Errors
    ///
    /// Returns an error if the deletion fails
    async fn delete_edge(&self, id: &str) -> Result<bool>;

    // ========================================================================
    // Graph Traversal
    // ========================================================================

    /// Traverse the graph from a starting node
    ///
    /// # Arguments
    ///
    /// * `start` - Starting node ID
    /// * `pattern` - Traversal pattern to follow
    /// * `max_depth` - Maximum depth to traverse
    ///
    /// # Returns
    ///
    /// Vector of paths found during traversal
    ///
    /// # Errors
    ///
    /// Returns an error if the traversal fails
    async fn traverse(
        &self,
        start: &str,
        pattern: TraversalPattern,
        max_depth: u32,
    ) -> Result<Vec<Path>>;

    /// Find the shortest path between two nodes
    ///
    /// # Arguments
    ///
    /// * `from` - Source node ID
    /// * `to` - Target node ID
    ///
    /// # Returns
    ///
    /// The shortest path if one exists, None otherwise
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn shortest_path(&self, from: &str, to: &str) -> Result<Option<Path>>;

    /// Get neighboring nodes
    ///
    /// # Arguments
    ///
    /// * `node_id` - Node ID
    /// * `direction` - Direction to traverse
    /// * `edge_types` - Types of edges to follow (empty means all types)
    ///
    /// # Returns
    ///
    /// Vector of neighboring nodes
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn neighbors(
        &self,
        node_id: &str,
        direction: Direction,
        edge_types: &[&str],
    ) -> Result<Vec<Node>>;

    // ========================================================================
    // Pattern Matching
    // ========================================================================

    /// Execute a Cypher-like pattern matching query
    ///
    /// # Arguments
    ///
    /// * `query` - Query string (Cypher or database-specific syntax)
    /// * `params` - Query parameters
    ///
    /// # Returns
    ///
    /// Vector of result records
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails
    async fn query_cypher(
        &self,
        query: &str,
        params: HashMap<String, Value>,
    ) -> Result<Vec<Record>>;

    // ========================================================================
    // Graph Algorithms
    // ========================================================================

    /// Calculate PageRank scores for nodes
    ///
    /// # Arguments
    ///
    /// * `iterations` - Number of iterations to run
    /// * `damping` - Damping factor (typically 0.85)
    ///
    /// # Returns
    ///
    /// Map of node IDs to PageRank scores
    ///
    /// # Errors
    ///
    /// Returns an error if the algorithm fails
    async fn pagerank(&self, iterations: u32, damping: f64) -> Result<HashMap<String, f64>>;

    /// Calculate betweenness centrality for specified nodes
    ///
    /// # Arguments
    ///
    /// * `node_ids` - Node IDs to calculate centrality for (empty means all nodes)
    ///
    /// # Returns
    ///
    /// Map of node IDs to betweenness centrality scores
    ///
    /// # Errors
    ///
    /// Returns an error if the algorithm fails
    async fn betweenness_centrality(&self, node_ids: Vec<String>) -> Result<HashMap<String, f64>>;

    /// Detect communities in the graph
    ///
    /// # Arguments
    ///
    /// * `algorithm` - Community detection algorithm to use
    ///
    /// # Returns
    ///
    /// Vector of communities, where each community is a vector of node IDs
    ///
    /// # Errors
    ///
    /// Returns an error if the algorithm fails
    async fn community_detection(&self, algorithm: CommunityAlgorithm) -> Result<Vec<Vec<String>>>;
}

// ============================================================================
// Utility Functions
// ============================================================================

/// Convert a node to a result set row
///
/// # Arguments
///
/// * `node` - Node to convert
///
/// # Returns
///
/// A row containing the node's data
pub fn node_to_row(node: &Node) -> Row {
    let mut row = Row::new();
    let mut index = 0;

    // Add node ID
    row.insert("id".to_string(), Value::String(node.id.clone()), index);
    index += 1;

    // Add labels as a comma-separated string
    row.insert(
        "labels".to_string(),
        Value::String(node.labels.join(",")),
        index,
    );
    index += 1;

    // Add each property as a separate column
    for (key, value) in &node.properties {
        row.insert(key.clone(), value.clone(), index);
        index += 1;
    }

    row
}

/// Convert an edge to a result set row
///
/// # Arguments
///
/// * `edge` - Edge to convert
///
/// # Returns
///
/// A row containing the edge's data
pub fn edge_to_row(edge: &Edge) -> Row {
    let mut row = Row::new();
    let mut index = 0;

    // Add edge ID
    row.insert("id".to_string(), Value::String(edge.id.clone()), index);
    index += 1;

    // Add from node ID
    row.insert("from".to_string(), Value::String(edge.from.clone()), index);
    index += 1;

    // Add to node ID
    row.insert("to".to_string(), Value::String(edge.to.clone()), index);
    index += 1;

    // Add edge type
    row.insert("type".to_string(), Value::String(edge.edge_type.clone()), index);
    index += 1;

    // Add each property as a separate column
    for (key, value) in &edge.properties {
        row.insert(key.clone(), value.clone(), index);
        index += 1;
    }

    row
}

/// Convert a path to multiple result set rows
///
/// # Arguments
///
/// * `path` - Path to convert
///
/// # Returns
///
/// Vector of rows, one for each segment (node-edge pair) in the path
pub fn path_to_rows(path: &Path) -> Vec<Row> {
    let mut rows = Vec::new();

    for (i, node) in path.nodes.iter().enumerate() {
        let mut row = Row::new();
        let mut index = 0;

        // Add segment index
        row.insert("segment".to_string(), Value::I32(i as i32), index);
        index += 1;

        // Add node data
        row.insert("node_id".to_string(), Value::String(node.id.clone()), index);
        index += 1;
        row.insert("node_labels".to_string(), Value::String(node.labels.join(",")), index);
        index += 1;

        // Add edge data if not the last node
        if i < path.edges.len() {
            let edge = &path.edges[i];
            row.insert("edge_id".to_string(), Value::String(edge.id.clone()), index);
            index += 1;
            row.insert("edge_type".to_string(), Value::String(edge.edge_type.clone()), index);
            index += 1;
            row.insert("edge_to".to_string(), Value::String(edge.to.clone()), index);
        } else {
            row.insert("edge_id".to_string(), Value::Null, index);
            index += 1;
            row.insert("edge_type".to_string(), Value::Null, index);
            index += 1;
            row.insert("edge_to".to_string(), Value::Null, index);
        }

        rows.push(row);
    }

    rows
}

/// Convert query records to a result set
///
/// # Arguments
///
/// * `records` - Records to convert
///
/// # Returns
///
/// A result set containing all records
///
/// # Errors
///
/// Returns an error if conversion fails
pub fn records_to_result_set(records: Vec<Record>) -> Result<ResultSet> {
    if records.is_empty() {
        return Ok(ResultSet::new(Vec::new(), 0));
    }

    // Collect all unique field names from all records
    let mut field_names: Vec<String> = Vec::new();
    for record in &records {
        for field_name in record.fields.keys() {
            if !field_names.contains(field_name) {
                field_names.push(field_name.clone());
            }
        }
    }
    field_names.sort();

    // Create column metadata
    let columns: Vec<ColumnMetadata> = field_names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            ColumnMetadata::new(name.clone(), SqlType::Text, true, i)
        })
        .collect();

    // Convert records to rows
    let mut builder = ResultSetBuilder::new();
    builder.add_columns(columns);

    for record in records {
        let mut row = Row::new();
        for (index, field_name) in field_names.iter().enumerate() {
            let value = match record.fields.get(field_name) {
                Some(RecordValue::Scalar(v)) => v.clone(),
                Some(RecordValue::Node(n)) => Value::String(format!("Node({})", n.id)),
                Some(RecordValue::Edge(e)) => Value::String(format!("Edge({})", e.id)),
                Some(RecordValue::Path(p)) => Value::String(format!("Path(length={})", p.length)),
                None => Value::Null,
            };
            row.insert(field_name.clone(), value, index);
        }
        builder.add_row(row).map_err(|e| {
            NoSqlError::SerializationError(format!("Failed to add row: {}", e))
        })?;
    }

    Ok(builder.build())
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_node_creation() {
        let mut node = Node::new("user:1", vec!["User".to_string(), "Person".to_string()]);
        assert_eq!(node.id, "user:1");
        assert_eq!(node.labels.len(), 2);
        assert!(node.has_label("User"));
        assert!(node.has_label("Person"));

        node.set_property("name", Value::String("Alice".to_string()));
        assert_eq!(node.get_property("name"), Some(&Value::String("Alice".to_string())));
    }

    #[test]
    fn test_node_add_label() {
        let mut node = Node::new("user:1", vec!["User".to_string()]);
        node.add_label("Person");
        assert_eq!(node.labels.len(), 2);
        
        // Adding duplicate label should not increase count
        node.add_label("User");
        assert_eq!(node.labels.len(), 2);
    }

    #[test]
    fn test_edge_creation() {
        let mut edge = Edge::new("edge:1", "user:1", "user:2", "FRIENDS_WITH");
        assert_eq!(edge.id, "edge:1");
        assert_eq!(edge.from, "user:1");
        assert_eq!(edge.to, "user:2");
        assert_eq!(edge.edge_type, "FRIENDS_WITH");

        edge.set_property("since", Value::String("2020-01-15".to_string()));
        assert_eq!(edge.get_property("since"), Some(&Value::String("2020-01-15".to_string())));
    }

    #[test]
    fn test_path_creation() {
        let node1 = Node::new("user:1", vec!["User".to_string()]);
        let node2 = Node::new("user:2", vec!["User".to_string()]);
        let edge = Edge::new("edge:1", "user:1", "user:2", "FRIENDS_WITH");

        let mut path = Path::with_start(node1.clone());
        assert_eq!(path.length, 0);
        assert_eq!(path.nodes.len(), 1);

        path.add_segment(edge, node2.clone()).unwrap();
        assert_eq!(path.length, 1);
        assert_eq!(path.nodes.len(), 2);
        assert_eq!(path.edges.len(), 1);
    }

    #[test]
    fn test_path_reverse() {
        let node1 = Node::new("user:1", vec!["User".to_string()]);
        let node2 = Node::new("user:2", vec!["User".to_string()]);
        let edge = Edge::new("edge:1", "user:1", "user:2", "FRIENDS_WITH");

        let mut path = Path::with_start(node1.clone());
        path.add_segment(edge, node2.clone()).unwrap();

        let reversed = path.reverse();
        assert_eq!(reversed.start_node().unwrap().id, "user:2");
        assert_eq!(reversed.end_node().unwrap().id, "user:1");
        assert_eq!(reversed.edges[0].from, "user:2");
        assert_eq!(reversed.edges[0].to, "user:1");
    }

    #[test]
    fn test_graph_query_builder() {
        let query = GraphQuery::new()
            .match_nodes("(n:User)")
            .where_clause("n.age > 25")
            .return_fields(&["n.name", "n.age"])
            .order_by("n.name", true)
            .limit(10)
            .build()
            .unwrap();

        assert!(query.contains("MATCH (n:User)"));
        assert!(query.contains("WHERE n.age > 25"));
        assert!(query.contains("RETURN n.name, n.age"));
        assert!(query.contains("ORDER BY n.name ASC"));
        assert!(query.contains("LIMIT 10"));
    }

    #[test]
    fn test_graph_query_builder_error() {
        let query = GraphQuery::new()
            .where_clause("n.age > 25")
            .build();

        assert!(query.is_err());
    }

    #[test]
    fn test_record_creation() {
        let mut record = Record::new();
        record.insert("name", RecordValue::Scalar(Value::String("Alice".to_string())));
        
        let node = Node::new("user:1", vec!["User".to_string()]);
        record.insert("user", RecordValue::Node(node));

        assert!(record.get("name").is_some());
        assert!(record.get("user").is_some());
    }

    #[test]
    fn test_node_to_row() {
        let mut node = Node::new("user:1", vec!["User".to_string(), "Person".to_string()]);
        node.set_property("name", Value::String("Alice".to_string()));
        node.set_property("age", Value::I32(30));

        let row = node_to_row(&node);
        assert!(row.contains("id"));
        assert!(row.contains("labels"));
        assert!(row.contains("name"));
        assert!(row.contains("age"));
    }

    #[test]
    fn test_edge_to_row() {
        let mut edge = Edge::new("edge:1", "user:1", "user:2", "FRIENDS_WITH");
        edge.set_property("since", Value::String("2020-01-15".to_string()));

        let row = edge_to_row(&edge);
        assert!(row.contains("id"));
        assert!(row.contains("from"));
        assert!(row.contains("to"));
        assert!(row.contains("type"));
        assert!(row.contains("since"));
    }

    #[test]
    fn test_path_to_rows() {
        let node1 = Node::new("user:1", vec!["User".to_string()]);
        let node2 = Node::new("user:2", vec!["User".to_string()]);
        let edge = Edge::new("edge:1", "user:1", "user:2", "FRIENDS_WITH");

        let mut path = Path::with_start(node1);
        path.add_segment(edge, node2).unwrap();

        let rows = path_to_rows(&path);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].contains("segment"));
        assert!(rows[0].contains("node_id"));
        assert!(rows[0].contains("edge_id"));
    }

    #[test]
    fn test_traversal_pattern() {
        let pattern = TraversalPattern::OutgoingEdges {
            edge_types: vec!["FRIENDS_WITH".to_string()],
        };
        
        match pattern {
            TraversalPattern::OutgoingEdges { edge_types } => {
                assert_eq!(edge_types.len(), 1);
                assert_eq!(edge_types[0], "FRIENDS_WITH");
            }
            _ => panic!("Wrong pattern type"),
        }
    }

    #[test]
    fn test_community_algorithm() {
        let algo = CommunityAlgorithm::Louvain;
        assert_eq!(algo, CommunityAlgorithm::Louvain);
        assert_ne!(algo, CommunityAlgorithm::LabelPropagation);
    }
}